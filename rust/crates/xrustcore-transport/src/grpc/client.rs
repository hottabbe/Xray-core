use std::{
    collections::VecDeque,
    future::poll_fn,
    net::IpAddr,
    pin::Pin,
    sync::{Arc, Weak, atomic::Ordering},
    task::Poll,
};

use h2::client::{Builder, SendRequest};
use http::{
    Request, Uri, Version,
    header::{CONTENT_TYPE, TE, USER_AGENT},
};
use tokio::sync::Mutex;
use xrustcore_core::async_trait;
use xrustcore_net::{Address, AddressFamilyPreference, Destination, DomainStrategy};

use super::{
    CONNECTION_WINDOW, CONTENT, Grpc, MAX_HEADERS, Mode, Settings,
    connection::{Connection, Data, Keepalive},
    stream::Stream,
};
use crate::{
    BoxStream, DialContext, MemoryStreamConfig, SecurityType, StreamDialer, TransportError,
    http_common::{authority, take_xff},
    raw,
    stream::with_budget,
    tls,
};

type Slot = Arc<Mutex<Option<Client>>>;

struct Entry {
    config: Weak<MemoryStreamConfig>,
    destination: Destination,
    resolved: Option<IpAddr>,
    family: AddressFamilyPreference,
    strategy: DomainStrategy,
    slot: Slot,
}

/// One connection per dialer configuration and endpoint. A Weak key prevents
/// sharing across trust policies, even if Arc::make_mut changes a config.
#[derive(Default)]
pub(super) struct Pool(Mutex<VecDeque<Entry>>);

impl Pool {
    async fn slot(&self, ctx: &DialContext) -> Slot {
        let config = Arc::downgrade(&ctx.stream_config);
        let mut entries = self.0.lock().await;
        entries.retain(|entry| entry.config.strong_count() != 0);
        let existing = entries
            .iter()
            .position(|entry| {
                entry.config.ptr_eq(&config)
                    && entry.destination == ctx.destination
                    && entry.resolved == ctx.resolved_addr
                    && entry.family == ctx.address_family
                    && entry.strategy == ctx.resolve_strategy
            })
            .and_then(|i| entries.remove(i));
        if entries.len() == 64 {
            entries.pop_front(); // active RPCs retain their own h2 handles
        }
        let entry = existing.unwrap_or_else(|| Entry {
            config,
            destination: ctx.destination.clone(),
            resolved: ctx.resolved_addr,
            family: ctx.address_family,
            strategy: ctx.resolve_strategy,
            slot: Slot::default(),
        });
        let slot = entry.slot.clone();
        entries.push_back(entry);
        slot
    }
}

#[async_trait]
impl StreamDialer for Grpc {
    async fn dial(&self, ctx: DialContext) -> Result<BoxStream, TransportError> {
        with_budget(&ctx.cancel, ctx.timeout, async {
            raw::validate_base(&ctx.stream_config)?;
            if let Some(tag) = ctx.dialer_proxy.as_ref().filter(|s| !s.is_empty()) {
                return Err(TransportError::UnsupportedDialerProxy(tag.clone()));
            }
            // Serialize only setup and stream creation for this endpoint.
            let slot = self.clients.slot(&ctx).await;
            let mut slot = slot.lock().await;
            if let Some(client) = slot.as_mut() {
                if client.ready().await.is_ok() {
                    return client.open(&ctx).await;
                }
                // GOAWAY or a dead socket. Never replay a submitted RPC.
                *slot = None;
            }
            let client = slot.insert(Client::connect(&ctx).await?);
            client.open(&ctx).await
        })
        .await
    }
}

struct Client {
    sender: SendRequest<Data>,
    request: Request<()>,
    mode: Mode,
    shared: Arc<Connection>,
}

impl Client {
    async fn connect(ctx: &DialContext) -> Result<Self, TransportError> {
        let settings = Settings::parse(&ctx.stream_config)?;
        let client = if ctx.stream_config.security_type == SecurityType::Tls {
            Some(tls::Client::prepare(ctx).await?)
        } else {
            None
        };
        let (request, mode) = request(ctx, &settings, client.as_ref())?;
        let mut sockopt = ctx.stream_config.sockopt.clone();
        if let Some(opts) = &mut sockopt {
            take_xff(opts);
        }
        let socket = raw::dial_raw(ctx, sockopt.as_ref()).await?;
        let socket = match client {
            Some(client) => client.connect_alpn(socket, b"h2").await?,
            None => socket,
        };
        let (shared, socket) = Connection::new(socket)?;
        let mut builder = Builder::new();
        builder
            .enable_push(false)
            .initial_max_send_streams(0)
            .initial_connection_window_size(CONNECTION_WINDOW)
            .max_header_list_size(MAX_HEADERS);
        if settings.config.initial_windows_size >= 65535 {
            builder.initial_window_size(settings.config.initial_windows_size as u32);
        }
        let (sender, mut connection) = builder.handshake(socket).await?;
        // h2's client handshake writes the preface but doesn't wait for
        // SETTINGS. A zero initial limit is replaced by the peer's SETTINGS.
        // Wait for that under the dial deadline, not for response HEADERS:
        // grpc-go may only send those after receiving application data.
        poll_fn(|cx| {
            if let Poll::Ready(result) = Pin::new(&mut connection).poll(cx) {
                result?;
                return Poll::Ready(Err(TransportError::Grpc(
                    "connection closed before SETTINGS",
                )));
            }
            if connection.max_concurrent_send_streams() == 0 {
                Poll::Pending
            } else {
                Poll::Ready(Ok(()))
            }
        })
        .await?;
        let keepalive = Keepalive::new(&settings.config, false);
        let monitor = keepalive.monitor(connection.ping_pong(), shared.clone());
        let driver = shared.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = poll_fn(|cx| {
                    let result = Pin::new(&mut connection).poll(cx);
                    // A SETTINGS update can unblock a dial even while all
                    // previously available streams are still busy.
                    driver.available.notify_waiters();
                    result
                }) => (),
                () = monitor => (),
            }
        });
        Ok(Self {
            sender,
            request,
            mode,
            shared,
        })
    }

    async fn ready(&mut self) -> Result<(), h2::Error> {
        // h2 allows one request to be queued above the peer's limit; even
        // on cancellation it then sends HEADERS followed by RST_STREAM.
        // Wait before submitting so a timed-out dial doesn't open an RPC.
        loop {
            let available = self.shared.available.notified();
            poll_fn(|cx| self.sender.poll_ready(cx)).await?;
            if self.shared.active.load(Ordering::Relaxed) < self.sender.current_max_send_streams() {
                return Ok(());
            }
            available.await;
        }
    }

    async fn open(&self, ctx: &DialContext) -> Result<BoxStream, TransportError> {
        // A pending SendRequest retains the queued stream. Keep that reference
        // in this future, so cancelling a dial drops it along with both halves.
        let mut sender = self.sender.clone().ready().await?;
        let (response, send) = sender.send_request(self.request.clone(), false)?;
        // A stream queued behind the peer's concurrency limit is still dialing.
        poll_fn(|cx| sender.poll_ready(cx)).await?;
        Ok(Stream::client(
            self.shared.clone(),
            self.mode,
            response,
            send,
            &ctx.cancel,
        ))
    }
}

fn request(
    ctx: &DialContext,
    settings: &Settings,
    client: Option<&tls::Client>,
) -> Result<(Request<()>, Mode), TransportError> {
    let dest = &ctx.destination;
    let host = if !settings.config.authority.is_empty() {
        settings.config.authority.clone()
    } else if let Some(client) = client.filter(|c| c.explicit_name) {
        client.http_host()
    } else {
        match &dest.address {
            Address::Domain(name) => name.clone(),
            Address::Unix(_) => "localhost".to_owned(),
            addr => format!("{addr}:{}", dest.port),
        }
    };
    let (path, mode) = if settings.config.multi_mode {
        (&settings.multi, Mode::Multi)
    } else if settings.tun == settings.multi {
        (&settings.tun, Mode::Shared)
    } else {
        (&settings.tun, Mode::Single)
    };
    // Xray wraps TLS inside the custom dialer, then uses insecure.NewCredentials
    // in grpc-go. Consequently the HTTP/2 :scheme is http in both cases.
    let uri = Uri::builder()
        .scheme("http")
        .authority(authority(&host).ok_or(TransportError::InvalidConfig("invalid gRPC authority"))?)
        .path_and_query(path.as_str())
        .build()
        .map_err(|_| TransportError::InvalidConfig("invalid gRPC URI"))?;
    let request = Request::post(uri)
        .version(Version::HTTP_2)
        .header(CONTENT_TYPE, CONTENT)
        .header(TE, "trailers")
        .header(USER_AGENT, &settings.user_agent)
        .body(())
        .map_err(|_| TransportError::InvalidConfig("invalid gRPC headers"))?;
    Ok((request, mode))
}
