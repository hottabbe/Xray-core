use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use futures_util::{StreamExt, stream::FuturesUnordered};
use tokio::{sync::mpsc, task::JoinHandle};
use xrustcore_core::async_trait;
use xrustcore_net::Address;
use xrustcore_session::CancellationToken;

use super::{Driver, Endpoint, Mkcp, READ_SIZE, Settings, session::Session, udp};
use crate::{
    BoxStream, ListenContext, Listener, SecurityType, StreamAddr, StreamListener, TransportError,
    raw, stream::with_budget, tls,
};

const ACCEPT_QUEUE: usize = 32;
const MAX_SESSIONS: usize = 256;
type Accepted = Result<BoxStream, TransportError>;

struct KcpListener {
    address: StreamAddr,
    cancel: CancellationToken,
    incoming: mpsc::Receiver<Accepted>,
    task: JoinHandle<()>,
}

#[async_trait]
impl StreamListener for Mkcp {
    async fn listen(&self, ctx: ListenContext) -> Result<Box<dyn Listener>, TransportError> {
        let cancel = ctx.cancel.child_token();
        let (endpoint, tls) = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(TransportError::Cancelled),
            result = async {
                let (settings, masks) = Settings::parse(&ctx.stream_config)?;
                masks.validate_server()?;
                let options = raw::socket_options(ctx.stream_config.sockopt.as_ref(), true)?;
                let mut bind = udp(&ctx.bind)?;
                if let Address::Domain(name) = &bind.address {
                    if name != "localhost" {
                        return Err(TransportError::InvalidConfig("mKCP bind requires an IP or localhost"));
                    }
                    bind.address = Address::Ipv4(Ipv4Addr::LOCALHOST);
                }
                let server = if ctx.stream_config.security_type == SecurityType::Tls {
                    Some(tls::Server::prepare(&ctx).await?)
                } else {
                    None
                };
                let socket = options.listen_udp(&bind).await?;
                Ok::<_, TransportError>((Endpoint::new(masks.wrap_server(socket)?, settings)?, server))
            } => result?,
        };
        let address = StreamAddr::Ip(endpoint.local);
        let (out, incoming) = mpsc::channel(ACCEPT_QUEUE);
        let token = cancel.clone();
        let task = tokio::spawn(async move {
            tokio::select! {
                biased;
                () = token.cancelled() => {}
                result = endpoint.serve(tls, ctx.handshake_timeout, &token, &out) => {
                    if let Err(error) = result {
                        let _ = out.try_send(Err(error.into()));
                    }
                }
            }
        });
        Ok(Box::new(KcpListener {
            address,
            cancel,
            incoming,
            task,
        }))
    }
}

impl Endpoint {
    /// One socket owner. All per-session futures borrow it and are dropped
    /// together on cancellation, including unfinished TLS handshakes.
    async fn serve(
        &self,
        tls: Option<tls::Server>,
        timeout: Duration,
        cancel: &CancellationToken,
        out: &mpsc::Sender<Accepted>,
    ) -> std::io::Result<()> {
        let mut sessions = HashMap::<(SocketAddr, u16), Arc<Session>>::new();
        let mut drivers = FuturesUnordered::new();
        let mut handshakes = FuturesUnordered::new();
        let mut buf = vec![0; READ_SIZE];
        loop {
            tokio::select! {
                Some(key) = drivers.next(), if !drivers.is_empty() => {
                    sessions.remove(&key);
                }
                Some(()) = handshakes.next(), if !handshakes.is_empty() => {}
                packet = self.receive(&mut buf) => {
                    let (peer, conv, segments) = packet?;
                    let key = (peer, conv);
                    if let Some(session) = sessions.get(&key) {
                        session.input(segments);
                        continue;
                    }
                    if sessions.len() >= MAX_SESSIONS
                        || !segments.first().is_some_and(|s| s.can_open(self.settings.downlink))
                    {
                        continue;
                    }
                    // Bound both the number of handshakes and the result queue.
                    // Never wait on an application accept from the UDP receive loop.
                    let Ok(permit) = out.try_reserve() else { continue };
                    let (driver, stream) = Driver::open(self, peer, conv);
                    driver.session.input(segments);
                    sessions.insert(key, driver.session.clone());
                    drivers.push(async move {
                        driver.run(self).await;
                        key
                    });
                    if let Some(server) = tls.as_ref() {
                        handshakes.push(async move {
                            permit.send(with_budget(cancel, timeout, server.accept(stream)).await);
                        });
                    } else {
                        permit.send(Ok(stream));
                    }
                }
            }
        }
    }
}

impl Drop for KcpListener {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

#[async_trait]
impl Listener for KcpListener {
    fn local_addr(&self) -> &StreamAddr {
        &self.address
    }

    async fn accept(&mut self) -> Accepted {
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => Err(TransportError::Cancelled),
            result = self.incoming.recv() => result.unwrap_or(Err(TransportError::Cancelled)),
        }
    }

    async fn close(mut self: Box<Self>) {
        self.cancel.cancel();
        let _ = (&mut self.task).await;
    }
}
