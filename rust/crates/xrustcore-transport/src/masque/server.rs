//! MASQUE server listener over HTTP/2 (TCP+TLS) and HTTP/3 (QUIC).

use std::{net::SocketAddr, sync::Arc, time::Duration};

use tokio::{sync::mpsc, task::JoinHandle};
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
    #[allow(dead_code)]
    settings: Arc<Settings>,
    local_addrs: Vec<SocketAddr>,
    incoming: mpsc::Receiver<MasqueConn>,
    cancel: CancellationToken,
    tasks: Vec<JoinHandle<()>>,
    h3_listener: Option<Box<dyn Listener>>,
}

struct H2Acceptor {
    settings: Arc<Settings>,
    out: mpsc::Sender<MasqueConn>,
    cancel: CancellationToken,
    budget: Duration,
    filter: Option<MasqueRequestFilter>,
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
        let settings = Arc::new(Settings::parse(&ctx.stream_config)?);
        if matches!(ctx.bind.address, Address::Domain(_)) {
            return Err(TransportError::InvalidConfig(
                "MASQUE listener address is a domain",
            ));
        }
        let (h2_enabled, h3_enabled) = config::server_versions(&settings.tls);
        let cancel = ctx.cancel.child_token();
        let (out_tx, incoming) = mpsc::channel(128);
        let mut local_addrs = Vec::new();
        let mut tasks = Vec::new();
        let mut h3_listener: Option<Box<dyn Listener>> = None;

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
            let serve_out = out_tx.clone();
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
                local_addrs.push(addr);
            }
            h3_listener = Some(listener);
        }

        if h2_enabled {
            let result = bind_h2(
                &settings,
                ctx,
                cancel.clone(),
                out_tx.clone(),
                &mut local_addrs,
                filter,
            )
            .await;
            match result {
                Ok(task) => tasks.push(task),
                Err(error) => {
                    cancel.cancel();
                    if let Some(listener) = h3_listener.take() {
                        listener.close().await;
                    }
                    return Err(error);
                }
            }
        }
        drop(out_tx);

        Ok(Self {
            settings,
            local_addrs,
            incoming,
            cancel,
            tasks,
            h3_listener,
        })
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

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addrs.first().copied()
    }

    /// Wait for the next valid CONNECT-IP tunnel.
    pub async fn accept(&mut self) -> Result<MasqueConn, TransportError> {
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => Err(TransportError::Cancelled),
            item = self.incoming.recv() => item.ok_or(TransportError::Cancelled),
        }
    }

    /// Stop listeners and wait for their tasks to release sockets.
    pub async fn close(mut self) {
        self.cancel.cancel();
        if let Some(listener) = self.h3_listener.take() {
            listener.close().await;
        }
        for task in self.tasks.drain(..) {
            let _ = task.await;
        }
    }
}

async fn bind_h2(
    settings: &Arc<Settings>,
    ctx: &ListenContext,
    cancel: CancellationToken,
    out: mpsc::Sender<MasqueConn>,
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
