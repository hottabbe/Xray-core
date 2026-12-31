//! MASQUE server listener over HTTP/2 (TCP+TLS) and HTTP/3 (QUIC).

use std::{
    net::SocketAddr,
    ops::Range,
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{
    sync::{mpsc, oneshot},
    task::JoinHandle,
};
use xrustcore_core::async_trait;
use xrustcore_net::Address;
use xrustcore_proto::TypedMessage;
use xrustcore_session::CancellationToken;

use super::{MasqueConn, MasqueRequestFilter, TransportError, config, config::Settings, h2, h3};
use crate::{
    BoxStream, ListenContext, Listener, StreamAddr, quic,
    raw::{self, Acceptor},
    tls,
};

/// Listening MASQUE server: accepts CONNECT-IP requests as packet tunnels.
pub struct MasqueServer {
    local_addrs: Vec<SocketAddr>,
    endpoint_ranges: Vec<Range<usize>>,
    incoming: mpsc::Receiver<PendingTunnel>,
    cancel: CancellationToken,
    tasks: Vec<JoinHandle<()>>,
    h3_listeners: Vec<Box<dyn Listener>>,
}

struct H2Acceptor {
    settings: Arc<Settings>,
    out: mpsc::Sender<PendingTunnel>,
    cancel: CancellationToken,
    budget: Duration,
    filter: Option<MasqueRequestFilter>,
}

/// A tunnel queued for the application may still disconnect before `accept`.
pub(super) struct PendingTunnel {
    conn: Arc<Mutex<Option<MasqueConn>>>,
    _received: oneshot::Sender<()>,
}

impl PendingTunnel {
    pub(super) async fn publish(
        permit: mpsc::Permit<'_, Self>,
        conn: MasqueConn,
        cancel: CancellationToken,
    ) {
        let ip = conn.connectip().clone();
        let conn = Arc::new(Mutex::new(Some(conn)));
        let (received, done) = oneshot::channel();
        permit.send(Self {
            conn: conn.clone(),
            _received: received,
        });
        tokio::select! {
            biased;
            _ = done => return,
            () = cancel.cancelled() => {}
            () = ip.closed() => {}
        }
        conn.lock().unwrap_or_else(|e| e.into_inner()).take();
    }

    fn take(self) -> Option<MasqueConn> {
        self.conn
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .filter(|conn| !conn.connectip().is_closed())
    }
}

impl Drop for PendingTunnel {
    fn drop(&mut self) {
        self.conn.lock().unwrap_or_else(|e| e.into_inner()).take();
    }
}

#[async_trait]
impl Acceptor for H2Acceptor {
    async fn accept(&self, stream: BoxStream) -> Result<Option<BoxStream>, TransportError> {
        let alpn_h2 = stream
            .tls_info()
            .and_then(|info| info.alpn)
            .is_some_and(|alpn| alpn == b"h2");
        if !alpn_h2 {
            return Ok(None);
        }
        let settings = self.settings.clone();
        let out = self.out.clone();
        let cancel = self.cancel.clone();
        let budget = self.budget;
        let filter = self.filter.clone();
        tokio::spawn(async move {
            h2::serve_connection(stream, settings, out, cancel, budget, filter).await;
        });
        Ok(None)
    }
}

impl MasqueServer {
    /// Bind the configured HTTP/2 and/or HTTP/3 listeners.
    pub async fn listen(ctx: &ListenContext) -> Result<Self, TransportError> {
        Self::listen_with_filter(ctx, None).await
    }

    /// Bind listeners and run `filter` on every validated CONNECT-IP request
    /// before the server accepts it. A rejection is returned to the peer as an
    /// HTTP error status (and optional response headers).
    pub async fn listen_with_filter(
        ctx: &ListenContext,
        filter: Option<MasqueRequestFilter>,
    ) -> Result<Self, TransportError> {
        Self::listen_many_with_filter(std::slice::from_ref(ctx), filter)
            .await
            .map_err(|(_, error)| error)
    }

    /// Bind listeners with a shared accept queue and request filter. The first
    /// endpoint's cancellation token governs the group. A bind error identifies
    /// the index of the failed endpoint.
    pub async fn listen_many_with_filter(
        endpoints: &[ListenContext],
        filter: Option<MasqueRequestFilter>,
    ) -> Result<Self, (usize, TransportError)> {
        let Some(first) = endpoints.first() else {
            return Err((
                0,
                TransportError::InvalidConfig("no MASQUE listener endpoints"),
            ));
        };
        let (out, incoming) = mpsc::channel(128);
        let mut server = Self {
            local_addrs: Vec::new(),
            endpoint_ranges: Vec::new(),
            incoming,
            cancel: first.cancel.child_token(),
            tasks: Vec::new(),
            h3_listeners: Vec::new(),
        };
        for (index, ctx) in endpoints.iter().enumerate() {
            let start = server.local_addrs.len();
            if let Err(error) = server.bind_endpoint(ctx, &out, filter.clone()).await {
                server.close().await;
                return Err((index, error));
            }
            server.endpoint_ranges.push(start..server.local_addrs.len());
        }
        Ok(server)
    }

    async fn bind_endpoint(
        &mut self,
        ctx: &ListenContext,
        out: &mpsc::Sender<PendingTunnel>,
        filter: Option<MasqueRequestFilter>,
    ) -> Result<(), TransportError> {
        let settings = Arc::new(Settings::parse(&ctx.stream_config)?);
        if matches!(ctx.bind.address, Address::Domain(_)) {
            return Err(TransportError::InvalidConfig(
                "MASQUE listener address is a domain",
            ));
        }
        let (h2_enabled, h3_enabled) = config::server_versions(&settings.tls);
        let cancel = self.cancel.clone();

        if h3_enabled {
            let h3_tls = tls::masque_h3_settings(&ctx.stream_config)?;
            let profile = quic::Profile::Masque {
                keep_alive: None,
                connection_id_len: None,
            };
            let setup = quic::Setup::parse_with_tls(&ctx.stream_config, profile, h3_tls)?;
            let bound = setup.bind(ctx).await?;
            let (_incoming_tx, incoming_rx) = mpsc::channel(1);
            let listener_cancel = cancel.clone();
            let serve_settings = settings.clone();
            let serve_out = out.clone();
            let serve_filter = filter.clone();
            let listener = bound.listen(cancel.clone(), incoming_rx, move |link, _deadline| {
                let conn = link.conn.clone();
                let local = Some(link.local);
                let settings = serve_settings.clone();
                let out = serve_out.clone();
                let cancel = listener_cancel.clone();
                let filter = serve_filter.clone();
                async move {
                    h3::serve_connection(conn, local, settings, out, cancel, filter).await;
                    Ok(())
                }
            });
            if let StreamAddr::Ip(addr) = listener.local_addr().clone() {
                self.local_addrs.push(addr);
            }
            self.h3_listeners.push(listener);
        }

        if h2_enabled {
            let task = bind_h2(
                &settings,
                ctx,
                cancel,
                out.clone(),
                &mut self.local_addrs,
                filter,
            )
            .await?;
            self.tasks.push(task);
        }
        Ok(())
    }

    pub async fn bind(ctx: &ListenContext) -> Result<Self, TransportError> {
        Self::listen(ctx).await
    }

    pub async fn bind_with_filter(
        ctx: &ListenContext,
        filter: Option<MasqueRequestFilter>,
    ) -> Result<Self, TransportError> {
        Self::listen_with_filter(ctx, filter).await
    }

    /// Local TCP and/or UDP listening addresses.
    pub fn local_addrs(&self) -> &[SocketAddr] {
        &self.local_addrs
    }

    /// Local addresses grouped by configured listening endpoint.
    pub fn endpoint_addrs(&self) -> impl Iterator<Item = &[SocketAddr]> {
        self.endpoint_ranges
            .iter()
            .map(|range| &self.local_addrs[range.clone()])
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addrs.first().copied()
    }

    /// Wait for the next valid CONNECT-IP tunnel.
    pub async fn accept(&mut self) -> Result<MasqueConn, TransportError> {
        loop {
            let item = tokio::select! {
                biased;
                () = self.cancel.cancelled() => return Err(TransportError::Cancelled),
                item = self.incoming.recv() => item.ok_or(TransportError::Cancelled)?,
            };
            if let Some(conn) = item.take() {
                return Ok(conn);
            }
        }
    }

    /// Stop listeners and wait for their tasks to release sockets.
    pub async fn close(mut self) {
        self.cancel.cancel();
        self.incoming.close();
        while self.incoming.try_recv().is_ok() {}
        for listener in self.h3_listeners.drain(..) {
            listener.close().await;
        }
        for task in self.tasks.drain(..) {
            let _ = task.await;
        }
    }
}

impl Drop for MasqueServer {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

async fn bind_h2(
    settings: &Arc<Settings>,
    ctx: &ListenContext,
    cancel: CancellationToken,
    out: mpsc::Sender<PendingTunnel>,
    local_addrs: &mut Vec<SocketAddr>,
    filter: Option<MasqueRequestFilter>,
) -> Result<JoinHandle<()>, TransportError> {
    let mut h2_config = (*ctx.stream_config).clone();
    let mut tls = settings.tls.clone();
    tls.next_protocol = vec!["h2".into()];
    h2_config.security_settings = Some(TypedMessage::pack(&tls));
    let h2_ctx = ListenContext {
        bind: ctx.bind.clone(),
        stream_config: Arc::new(h2_config),
        cancel: cancel.clone(),
        handshake_timeout: ctx.handshake_timeout,
        hysteria_users: None,
        hysteria_validator: None,
        hysteria_masquerade_error: None,
    };
    let acceptor = Arc::new(H2Acceptor {
        settings: settings.clone(),
        out,
        cancel: cancel.clone(),
        budget: ctx.handshake_timeout.min(config::H2_HANDSHAKE_TIMEOUT),
        filter,
    });
    let mut listener = raw::listen(h2_ctx, Some(acceptor)).await?;
    let address = match listener.local_addr().clone() {
        StreamAddr::Ip(addr) => addr,
        _ => {
            return Err(TransportError::InvalidConfig(
                "MASQUE HTTP/2 listener requires an IP address",
            ));
        }
    };
    local_addrs.push(address);
    let driver_cancel = cancel;
    Ok(tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                () = driver_cancel.cancelled() => break,
                result = listener.accept() => match result {
                    Ok(_) => {}
                    Err(TransportError::Cancelled) => break,
                    Err(_) => {}
                }
            }
        }
        listener.close().await;
    }))
}
