use std::{
    collections::VecDeque,
    convert::Infallible,
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http::{HeaderValue, Response, StatusCode, header};
use http_body_util::Full;
use hyper::{server::conn::http1, service::service_fn, upgrade::OnUpgrade};
use hyper_util::rt::{TokioIo, TokioTimer};
use percent_encoding::percent_decode_str;
use subtle::ConstantTimeEq;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
    task::{JoinHandle, JoinSet},
    time::{sleep, timeout},
};
use tokio_tungstenite::tungstenite::{
    Message, handshake::server::create_response_with_body, protocol::Role,
};
use xrustcore_session::CancellationToken;
use xrustcore_util::Uuid;

use super::{Client, MAX_TASK};
use crate::upgrade::websocket::{self, Ws};

const IDLE_CAPACITY: usize = 256;
const MAX_CONNECTIONS: usize = IDLE_CAPACITY + 32;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(4);
const PAGE: &str = include_str!("dialer.html");

type Handoff = oneshot::Sender<Ws>;

#[derive(Default)]
pub(super) struct Queue {
    idle: Mutex<VecDeque<oneshot::Sender<Handoff>>>,
    ready: Notify,
}

impl Queue {
    fn offer(&self) -> oneshot::Receiver<Handoff> {
        let (tx, rx) = oneshot::channel();
        let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        idle.retain(|tx| !tx.is_closed());
        idle.push_back(tx);
        self.ready.notify_waiters();
        rx
    }

    pub(super) async fn take(&self) -> Ws {
        loop {
            let ready = self.ready.notified();
            let idle = self
                .idle
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .pop_front();
            if let Some(idle) = idle {
                let (tx, rx) = oneshot::channel();
                if idle.send(tx).is_ok()
                    && let Ok(ws) = rx.await
                {
                    return ws;
                }
            } else {
                ready.await;
            }
        }
    }
}

pub(super) struct Server {
    pub(super) address: String,
    pub(super) local: SocketAddr,
    pub(super) client: Client,
    task: JoinHandle<()>,
}

impl Server {
    pub(super) async fn start(address: &str, cancel: CancellationToken) -> io::Result<Self> {
        let bind = if address.starts_with(':') {
            format!("0.0.0.0{address}")
        } else {
            address.to_owned()
        };
        let listener = TcpListener::bind(&bind).await?;
        let local = listener.local_addr()?;
        let token = Uuid::new_v4()?.to_string();
        let page = Bytes::from(PAGE.replace("csrfToken", &token));
        let client = Client {
            queue: Arc::default(),
            cancel,
        };
        let task = tokio::spawn(run(listener, token, page, client.clone()));
        Ok(Self {
            address: address.to_owned(),
            local,
            client,
            task,
        })
    }

    pub(super) async fn stop(&mut self) {
        self.client.cancel.cancel();
        let _ = (&mut self.task).await;
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.client.cancel.cancel();
    }
}

async fn run(listener: TcpListener, token: String, page: Bytes, client: Client) {
    let token: Arc<str> = token.into();
    let slots = Arc::new(Semaphore::new(IDLE_CAPACITY));
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = client.cancel.cancelled() => break,
            _ = connections.join_next(), if !connections.is_empty() => {},
            result = listener.accept(), if connections.len() < MAX_CONNECTIONS => match result {
                Ok((tcp, _)) => {
                    connections.spawn(serve(tcp, token.clone(), page.clone(), slots.clone(), client.queue.clone()));
                }
                Err(error) => {
                    tracing::warn!(%error, "Browser dialer accept failed");
                    tokio::select! {
                        () = client.cancel.cancelled() => break,
                        () = sleep(Duration::from_millis(100)) => {}
                    }
                }
            },
        }
    }
    drop(listener);
    connections.shutdown().await;
}

fn token_matches(query: &str, token: &str) -> bool {
    query
        .split('&')
        .filter_map(|field| field.split_once('='))
        .find(|(key, _)| percent_decode_str(key).eq("token".bytes()))
        .is_some_and(|(_, value)| {
            let value = percent_decode_str(value).decode_utf8_lossy();
            bool::from(token.as_bytes().ct_eq(value.as_bytes()))
        })
}

fn reject(status: StatusCode) -> Response<Full<Bytes>> {
    let mut response = Response::default();
    *response.status_mut() = status;
    response
}

async fn handshake(
    tcp: TcpStream,
    token: Arc<str>,
    page: Bytes,
    slots: Arc<Semaphore>,
) -> Option<(Ws, OwnedSemaphorePermit)> {
    let _ = tcp.set_nodelay(true);
    let (tx, mut rx) = mpsc::channel::<(OnUpgrade, OwnedSemaphorePermit)>(1);
    let service = service_fn(move |mut req: http::Request<_>| {
        let response = if req.uri().path() != "/websocket" {
            let mut response = Response::new(Full::new(page.clone()));
            response.headers_mut().insert(
                header::ACCESS_CONTROL_ALLOW_ORIGIN,
                HeaderValue::from_static("*"),
            );
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            );
            response
        } else if !req
            .uri()
            .query()
            .is_some_and(|query| token_matches(query, &token))
        {
            reject(StatusCode::FORBIDDEN)
        } else {
            match create_response_with_body(&req, Full::default) {
                Ok(response) => match slots.clone().try_acquire_owned() {
                    Ok(permit) => {
                        let _ = tx.try_send((hyper::upgrade::on(&mut req), permit));
                        response
                    }
                    Err(_) => reject(StatusCode::SERVICE_UNAVAILABLE),
                },
                Err(error) => {
                    tracing::warn!(%error, "Browser dialer http upgrade unexpected error");
                    reject(StatusCode::BAD_REQUEST)
                }
            }
        };
        std::future::ready(Ok::<_, Infallible>(response))
    });
    if http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HANDSHAKE_TIMEOUT)
        .max_buf_size(16 * 1024)
        .keep_alive(false)
        .serve_connection(TokioIo::new(tcp), service)
        .with_upgrades()
        .await
        .is_err()
    {
        return None;
    }
    let (upgrade, permit) = rx.try_recv().ok()?;
    let parts = upgrade.await.ok()?.downcast::<TokioIo<TcpStream>>().ok()?;
    let ws = Ws::from_partially_read(
        Box::new(parts.io.into_inner()),
        parts.read_buf.to_vec(),
        Role::Server,
        Some(websocket::config().max_write_buffer_size(MAX_TASK + 1024)),
    )
    .await;
    Some((ws, permit))
}

async fn serve(
    tcp: TcpStream,
    token: Arc<str>,
    page: Bytes,
    slots: Arc<Semaphore>,
    queue: Arc<Queue>,
) {
    let Ok(Some((mut ws, permit))) =
        timeout(HANDSHAKE_TIMEOUT, handshake(tcp, token, page, slots)).await
    else {
        return;
    };
    let mut handoff = queue.offer();
    loop {
        // Detect disconnected idle browsers without spending a task on them.
        tokio::select! {
            biased;
            message = ws.next() => match message {
                Some(Ok(Message::Ping(_))) => {
                    if !matches!(timeout(HANDSHAKE_TIMEOUT, ws.flush()).await, Ok(Ok(()))) {
                        return;
                    }
                }
                Some(Ok(Message::Close(_))) => {
                    drop(permit);
                    let _ = timeout(HANDSHAKE_TIMEOUT, ws.flush()).await;
                    return;
                }
                Some(Ok(Message::Pong(_))) => {}
                _ => return,
            },
            request = &mut handoff => {
                drop(permit);
                if let Ok(request) = request {
                    let _ = request.send(ws);
                }
                return;
            }
        }
    }
}
