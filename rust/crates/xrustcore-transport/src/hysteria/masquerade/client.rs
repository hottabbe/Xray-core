//! A single configured dial target. Pool by that target, not the rewritten
//! request authority. Use h2 directly to observe interim HEADERS (Hyper's
//! on_informational callback is HTTP/1-only).

use bytes::Bytes;
use futures_util::stream;
use http::{Request, Response, StatusCode, Version, header};
use http_body_util::{BodyExt, StreamBody};
use hyper::{
    body::{Body, Frame},
    client::conn::http1,
};
use hyper_util::rt::TokioIo;
use std::{
    future::poll_fn,
    io,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::{mpsc, watch};
use xrustcore_session::CancellationToken;

use super::{Origin, ProxyBody};

type H1 = http1::SendRequest<ProxyBody>;
type H2 = h2::client::SendRequest<Bytes>;
type Interim = mpsc::Sender<Response<()>>;

pub(super) struct Client {
    origin: Origin,
    pool: Arc<Mutex<Pool>>,
}

struct Pool {
    http1: Vec<(H1, watch::Sender<usize>)>,
    http2: Option<(H2, watch::Sender<usize>)>,
    max_idle: usize,
}

enum Sender {
    Http1(H1, Active),
    Http2(H2, Active),
}

// Count active requests, including concurrent HTTP/2 streams. Time in use
// never consumes the idle budget. There is no response header timeout in
// http.DefaultTransport.
struct Active(watch::Sender<usize>);

impl Active {
    fn new(count: watch::Sender<usize>) -> Self {
        count.send_modify(|n| *n += 1);
        Self(count)
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        self.0.send_modify(|n| *n -= 1);
    }
}

async fn drive(conn: impl Future, mut count: watch::Receiver<usize>) {
    let idle = async {
        loop {
            let unused = *count.borrow_and_update() == 0;
            tokio::select! {
                changed = count.changed() => if changed.is_err() {break;},
                () = tokio::time::sleep(Duration::from_secs(90)), if unused => break,
            }
        }
    };
    tokio::select! { _ = conn => (), () = idle => () }
}

impl Client {
    pub(super) fn new(origin: Origin, max_idle: usize) -> Self {
        // Even the larger Unix limit (32) fits Go's global limit of 100.
        Self {
            origin,
            pool: Arc::new(Mutex::new(Pool {
                http1: Vec::new(),
                http2: None,
                max_idle,
            })),
        }
    }

    async fn checkout(&self) -> io::Result<Sender> {
        let h2 = {
            let mut pool = self.pool.lock().unwrap();
            while let Some((sender, count)) = pool.http1.pop() {
                if sender.is_ready() && !count.is_closed() {
                    return Ok(Sender::Http1(sender, Active::new(count)));
                }
            }
            pool.http2
                .as_ref()
                .filter(|(_, count)| !count.is_closed())
                .map(|(sender, count)| (sender.clone(), Active::new(count.clone())))
        };
        if let Some((sender, active)) = h2
            && let Ok(sender) = sender.ready().await
        {
            return Ok(Sender::Http2(sender, active));
        }
        let socket = self.origin.connect().await?;
        let (count, rx) = watch::channel(0);
        let active = Active::new(count.clone());
        if socket.tls_info().and_then(|tls| tls.alpn) == Some(b"h2") {
            let (sender, conn) = h2::client::Builder::new()
                .enable_push(false)
                .handshake(socket)
                .await
                .map_err(io::Error::other)?;
            tokio::spawn(drive(conn, rx));
            let sender = sender.ready().await.map_err(io::Error::other)?;
            self.pool.lock().unwrap().http2 = Some((sender.clone(), count));
            Ok(Sender::Http2(sender, active))
        } else {
            let (mut sender, conn) = http1::handshake(TokioIo::new(socket))
                .await
                .map_err(io::Error::other)?;
            tokio::spawn(drive(conn, rx));
            sender.ready().await.map_err(io::Error::other)?;
            Ok(Sender::Http1(sender, active))
        }
    }

    pub(super) async fn request(
        &self,
        mut req: Request<ProxyBody>,
        interim: Interim,
        gate: CancellationToken,
        cancel: CancellationToken,
    ) -> io::Result<Response<ProxyBody>> {
        match self.checkout().await? {
            Sender::Http1(mut sender, active) => {
                if let Origin::Tcp {
                    tls: None,
                    proxy: Some(proxy),
                    ..
                } = &self.origin
                {
                    if let Some(auth) = &proxy.authorization {
                        req.headers_mut()
                            .insert(header::PROXY_AUTHORIZATION, auth.clone());
                    }
                } else {
                    *req.uri_mut() = req
                        .uri()
                        .path_and_query()
                        .ok_or(io::ErrorKind::InvalidInput)?
                        .as_str()
                        .parse()
                        .map_err(io::Error::other)?;
                }
                let continued = gate.clone();
                hyper::ext::on_informational(&mut req, move |info| {
                    if info.status() == StatusCode::CONTINUE {
                        continued.cancel();
                    }
                    let mut response = Response::new(());
                    *response.status_mut() = info.status();
                    *response.headers_mut() = info.headers().clone();
                    // This callback runs synchronously on the connection
                    // driver. Bound queued interim headers from an origin.
                    let _ = interim.try_send(response);
                });
                let response = sender.send_request(req).await.map_err(io::Error::other)?;
                // A terminal response without a 100 releases the writer
                // immediately if the connection is to remain reusable.
                if !super::has_token(response.headers(), header::CONNECTION, b"close") {
                    gate.cancel();
                }
                let pool = Arc::downgrade(&self.pool);
                tokio::spawn(async move {
                    tokio::select! {
                        biased;
                        ready = sender.ready() => if ready.is_err() {return;},
                        () = cancel.cancelled() => return,
                    }
                    if let Some(pool) = pool.upgrade() {
                        let mut pool = pool.lock().unwrap();
                        pool.http1.retain(|(s, _)| !s.is_closed());
                        if pool.http1.len() < pool.max_idle {
                            pool.http1.push((sender, active.0.clone()));
                        }
                    }
                });
                Ok(response.map(|body| body.map_err(io::Error::other).boxed_unsync()))
            }
            Sender::Http2(mut sender, active) => {
                *req.version_mut() = Version::HTTP_2;
                req.headers_mut().remove(header::HOST);
                req.headers_mut().remove(header::TRANSFER_ENCODING);
                let (parts, body) = req.into_parts();
                let empty = body.is_end_stream();
                let (mut future, tx) = sender
                    .send_request(Request::from_parts(parts, ()), empty)
                    .map_err(io::Error::other)?;
                if !empty {
                    tokio::spawn(async move {
                        tokio::select! {
                            () = cancel.cancelled() => (),
                            _ = upload(tx,body) => (),
                        }
                    });
                }
                while let Some(info) = poll_fn(|cx| future.poll_informational(cx)).await {
                    let info = info.map_err(io::Error::other)?;
                    if info.status() == StatusCode::CONTINUE {
                        gate.cancel();
                    }
                    interim.send(info).await.map_err(io::Error::other)?;
                }
                let response = future.await.map_err(io::Error::other)?;
                Ok(response.map(|stream| download(stream, active)))
            }
        }
    }
}

async fn upload(mut tx: h2::SendStream<Bytes>, mut body: ProxyBody) -> io::Result<()> {
    while let Some(frame) = body.frame().await {
        let frame = match frame {
            Ok(frame) => frame,
            Err(error) => {
                tx.send_reset(h2::Reason::CANCEL);
                return Err(error);
            }
        };
        match frame.into_data() {
            Ok(mut bytes) => {
                while !bytes.is_empty() {
                    tx.reserve_capacity(bytes.len());
                    let n = poll_fn(|cx| tx.poll_capacity(cx))
                        .await
                        .ok_or(io::ErrorKind::BrokenPipe)?
                        .map_err(io::Error::other)?;
                    tx.send_data(bytes.split_to(n.min(bytes.len())), false)
                        .map_err(io::Error::other)?;
                }
            }
            Err(frame) => {
                if let Ok(trailers) = frame.into_trailers() {
                    return tx.send_trailers(trailers).map_err(io::Error::other);
                }
            }
        }
    }
    tx.send_data(Bytes::new(), true).map_err(io::Error::other)
}

fn download(rx: h2::RecvStream, active: Active) -> ProxyBody {
    let frames = stream::try_unfold(Some((rx, active)), |state| async move {
        let Some((mut rx, active)) = state else {
            return Ok(None);
        };
        if let Some(data) = rx.data().await {
            let data = data.map_err(io::Error::other)?;
            rx.flow_control()
                .release_capacity(data.len())
                .map_err(io::Error::other)?;
            Ok(Some((Frame::data(data), Some((rx, active)))))
        } else {
            Ok(rx
                .trailers()
                .await
                .map_err(io::Error::other)?
                .map(|t| (Frame::trailers(t), None)))
        }
    });
    StreamBody::new(Box::pin(frames)).boxed_unsync()
}
