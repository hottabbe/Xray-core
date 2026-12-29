//! HTTP tunnels share the same socket metadata and defaults.

pub(crate) mod headers;

use std::{
    collections::VecDeque,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Weak},
    time::{SystemTime, UNIX_EPOCH},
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

pub(crate) fn days() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 86400
}

pub(crate) fn chrome_version(days: u64) -> usize {
    153 + (days.saturating_sub(20704 + 7) / 16) as usize
}

pub(crate) fn browser_agent(browser: &str, days: u64) -> String {
    if browser == "firefox" {
        let major = 155 + days.saturating_sub(20704) / 16;
        return format!(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{major}.0) Gecko/20100101 Firefox/{major}.0"
        );
    }
    let major = chrome_version(days);
    let suffix = if browser == "edge" {
        format!(" Edg/{major}.0.0.0")
    } else {
        String::new()
    };
    format!(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36{suffix}"
    )
}

/// Snapshot before passing the socket to a connection driver.
pub(crate) struct Metadata {
    pub(crate) peer: Option<StreamAddr>,
    pub(crate) local: Option<StreamAddr>,
    tls: Option<Negotiated>,
}

struct Negotiated {
    version: TlsVersion,
    alpn: Option<Vec<u8>>,
    server_name: Option<String>,
    resumed: bool,
}

impl Metadata {
    pub(crate) fn from_quic(link: &crate::quic::Connected) -> Self {
        Self {
            peer: Some(StreamAddr::Ip(link.conn.remote_address())),
            local: Some(StreamAddr::Ip(link.local)),
            tls: Some(Negotiated {
                version: TlsVersion::Tls13,
                alpn: Some(b"h3".to_vec()),
                server_name: link.sni.clone(),
                resumed: false, // not reported by Quinn
            }),
        }
    }

    pub(crate) fn from_socket(socket: &dyn AsyncStream) -> Self {
        Self {
            peer: socket.peer_addr().ok().flatten(),
            local: socket.local_addr().ok().flatten(),
            tls: socket.tls_info().map(|info| Negotiated {
                version: info.version,
                alpn: info.alpn.map(<[u8]>::to_vec),
                server_name: info.server_name.map(str::to_owned),
                resumed: info.resumed,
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
        })
    }
}

struct Entry<T> {
    config: Weak<MemoryStreamConfig>,
    destination: Destination,
    resolved: Option<IpAddr>,
    proxy_source: Option<SocketAddr>,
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
        let config = Arc::downgrade(&ctx.stream_config);
        let mut entries = self.0.lock().await;
        entries.retain(|entry| entry.config.strong_count() != 0);
        let existing = entries
            .iter()
            .position(|entry| {
                entry.config.ptr_eq(&config)
                    && entry.destination == ctx.destination
                    && entry.resolved == ctx.resolved_addr
                    && entry.proxy_source == ctx.proxy_source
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
            resolved: ctx.resolved_addr,
            proxy_source: ctx.proxy_source,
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
