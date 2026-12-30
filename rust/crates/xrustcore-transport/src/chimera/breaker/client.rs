use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    sync::Arc,
};

use bytes::Bytes;
use futures_util::{StreamExt, stream::FuturesUnordered};
use http::{Request, Response, StatusCode};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    time::{Instant, timeout_at},
};
use xrustcore_core::async_trait;
use xrustcore_session::CancellationToken;

use super::{Chunk, EOF, Id, MAX_CHUNK, Operation, WINDOW, read_chunk};
use crate::{
    AsyncStream, BoxStream, TransportError,
    chimera::{ClientPlan, HttpClient, Mode, VerifiedDial, connection, route12::Direct},
    http_common::Metadata,
};

/// Boundary with the TLS/H2 driver. Each dial returns a new verified socket,
/// including the greeting in tls13-full. Read at most MAX_CHUNK+1 response
/// bytes; never follow redirects. Errors here are lost requests, not HTTP
/// rejections: return the HTTP status even when it is not 2xx.
#[async_trait]
pub trait Exchange: Sync {
    type Socket: Send;
    async fn dial(&self) -> io::Result<Self::Socket>;
    async fn send(
        &self,
        socket: Self::Socket,
        request: Request<Bytes>,
    ) -> io::Result<Response<Bytes>>;
}

pub struct BreakerClient<'a, E> {
    exchange: &'a E,
    plan: &'a ClientPlan,
    id: Id,
}

struct Attempt<S> {
    socket: S,
    remaining: usize,
    deadline: Instant,
}

impl<'a, E: Exchange> BreakerClient<'a, E> {
    pub fn new(plan: &'a ClientPlan, exchange: &'a E) -> Result<Self, TransportError> {
        if plan.config.mode != Mode::Breaker {
            return Err(TransportError::InvalidConfig(
                "chimera: expected breaker mode",
            ));
        }
        Ok(Self {
            exchange,
            plan,
            id: Id::generate()?,
        })
    }

    async fn dial(
        &self,
        op: Operation,
        mut remaining: usize,
    ) -> Result<Attempt<E::Socket>, TransportError> {
        loop {
            let deadline = Instant::now() + op.timeout();
            let result = timeout_at(deadline, self.exchange.dial())
                .await
                .map_err(|_| TransportError::TimedOut(op.timeout()))
                .and_then(|r| r.map_err(Into::into));
            match result {
                Ok(socket) => {
                    return Ok(Attempt {
                        socket,
                        remaining,
                        deadline,
                    });
                }
                Err(e)
                    if remaining == 0
                        || self
                            .plan
                            .config
                            .route12
                            .as_ref()
                            .is_some_and(|r| r.direct == Direct::ResumeOnly) =>
                {
                    return Err(e);
                }
                Err(_) => remaining -= 1,
            }
        }
    }

    async fn request(
        &self,
        op: Operation,
        body: Bytes,
        prepared: Option<Attempt<E::Socket>>,
    ) -> Result<Chunk, TransportError> {
        self.request_on(op, body, prepared, |_| {}).await
    }

    async fn request_on(
        &self,
        op: Operation,
        body: Bytes,
        prepared: Option<Attempt<E::Socket>>,
        mut observe: impl FnMut(&E::Socket),
    ) -> Result<Chunk, TransportError> {
        let request = op.request(self.plan, &self.id, body)?;
        let mut attempt = match prepared {
            // A pipelined socket may have waited for the preceding ACK.
            Some(p) => Attempt {
                deadline: Instant::now() + op.timeout(),
                ..p
            },
            None => {
                self.dial(op, if op == Operation::Close { 0 } else { 2 })
                    .await?
            }
        };
        loop {
            let Attempt {
                socket,
                remaining,
                deadline,
            } = attempt;
            observe(&socket);
            let result = timeout_at(deadline, self.exchange.send(socket, request.clone()))
                .await
                .map_err(|_| TransportError::TimedOut(op.timeout()))
                .and_then(|r| r.map_err(Into::into));
            match result {
                Ok(reply) => {
                    if reply.status() != StatusCode::NO_CONTENT
                        && !(matches!(op, Operation::Down { .. })
                            && reply.status() == StatusCode::OK)
                    {
                        return Err(TransportError::HttpStatus(reply.status().as_u16()));
                    }
                    if reply.body().len() > MAX_CHUNK {
                        return Err(TransportError::Chimera("oversized breaker response"));
                    }
                    let eof = reply.headers().get(EOF).is_some_and(|v| v == "1");
                    return Ok(Chunk {
                        data: reply.into_body(),
                        eof,
                    });
                }
                Err(e) if remaining == 0 => return Err(e),
                Err(_) => attempt = self.dial(op, remaining - 1).await?,
            }
        }
    }

    pub async fn open(&self) -> Result<(), TransportError> {
        self.request(Operation::Open, Bytes::new(), None)
            .await
            .map(|_| ())
    }

    /// Drive the bounded application pipe after `open` succeeded. The
    /// establishment timeout must not be used as the session lifetime.
    pub async fn run(
        &self,
        io: impl AsyncRead + AsyncWrite + Unpin,
        cancel: CancellationToken,
    ) -> Result<(), TransportError> {
        let result = {
            let (mut reader, mut writer) = tokio::io::split(io);
            tokio::select! {
                () = cancel.cancelled() => Err(TransportError::Cancelled),
                result = self.upload(&mut reader) => result,
                result = self.download(&mut writer) => result,
            }
        };
        let _ = self.request(Operation::Close, Bytes::new(), None).await;
        result
    }

    async fn upload(&self, reader: &mut (impl AsyncRead + Unpin)) -> Result<(), TransportError> {
        let mut chunk = read_chunk(reader, true).await?;
        let mut prepared = None;
        for seq in 0..=u64::MAX {
            if chunk.data.is_empty() {
                return Ok(());
            }
            let send = self.request(Operation::Up(seq), chunk.data, prepared.take());
            if chunk.eof {
                send.await?;
                return Ok(());
            }
            if self.plan.config.breaker_pipeline {
                // Only TCP and TLS overlap. A lost ACK is retried in `send`
                // before the next POST can start. Dropping either side of the
                // join aborts the other, including a blocked pipe read.
                let next = async {
                    let chunk = read_chunk(reader, true).await?;
                    let socket = if chunk.data.is_empty() {
                        None
                    } else {
                        Some(self.dial(Operation::Up(seq.saturating_add(1)), 2).await?)
                    };
                    Ok::<_, TransportError>((chunk, socket))
                };
                (_, (chunk, prepared)) = tokio::try_join!(send, next)?;
            } else {
                send.await?;
                chunk = read_chunk(reader, true).await?;
            }
        }
        Err(TransportError::Chimera("breaker upload sequence exhausted"))
    }

    async fn download(&self, writer: &mut (impl AsyncWrite + Unpin)) -> Result<(), TransportError> {
        let mut requests = FuturesUnordered::new();
        let mut running = BTreeSet::new();
        let mut pending = BTreeMap::new();
        let mut window = 1;
        let mut next = 0u64;
        loop {
            for offset in 0..window {
                let Some(seq) = next.checked_add(offset) else {
                    break;
                };
                if pending.contains_key(&seq) || !running.insert(seq) {
                    continue;
                }
                let op = Operation::Down {
                    seq,
                    ack: next,
                    active: window > 1,
                };
                requests.push(async move { (seq, self.request(op, Bytes::new(), None).await) });
            }
            let (seq, chunk) = requests
                .next()
                .await
                .ok_or(TransportError::Chimera("empty breaker window"))?;
            running.remove(&seq);
            let chunk = chunk?;
            if chunk.data.is_empty() && !chunk.eof {
                window = 1;
                continue;
            }
            pending.insert(seq, chunk);
            while let Some(chunk) = pending.remove(&next) {
                writer.write_all(&chunk.data).await?;
                if chunk.eof {
                    return Ok(());
                }
                next = next.checked_add(1).ok_or(TransportError::Chimera(
                    "breaker download sequence exhausted",
                ))?;
                if chunk.data.len() > 4096 {
                    window = WINDOW as u64;
                }
            }
        }
    }
}

impl<D: VerifiedDial + 'static> HttpClient<D> {
    /// Finish the initial POST within the dial budget, then transfer just
    /// the authenticated session ID and client to the independent worker.
    pub(in crate::chimera) async fn open_breaker(
        self: Arc<Self>,
    ) -> Result<BoxStream, TransportError> {
        let breaker = self.breaker()?;
        let mut metadata = None;
        breaker
            .request_on(Operation::Open, Bytes::new(), None, |socket| {
                metadata = Some(Metadata::from_socket(socket as &dyn AsyncStream));
            })
            .await?;
        let meta = metadata.ok_or(TransportError::Chimera("missing breaker socket"))?;
        let id = breaker.id;
        let (app, worker) = tokio::io::duplex(MAX_CHUNK * 2);
        let cancel = CancellationToken::new();
        let stream = connection::connection(app, Arc::new(meta), None, cancel.clone(), None);
        tokio::spawn(async move {
            let breaker = BreakerClient {
                exchange: &*self,
                plan: &self.plan,
                id,
            };
            if breaker.run(worker, cancel.clone()).await.is_err() {
                cancel.cancel();
            }
        });
        Ok(stream)
    }
}
