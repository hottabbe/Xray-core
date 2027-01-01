//! Streaming extension to the Go browser-dialer protocol. Each direction
//! has one outstanding chunk; text control frames never carry tunnel bytes.

use std::{
    io,
    sync::{Arc, OnceLock},
    task::{Context, Poll},
};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message;
use xrustcore_session::CancellationToken;

use super::stream::Write;
use crate::{http_common::Metadata, upgrade::websocket::Ws};

pub(super) const CHUNK: usize = 64 * 1024;
const MAX_ERROR: usize = 4096;

pub(super) struct Response {
    credit: mpsc::Sender<()>,
    chunks: mpsc::Receiver<Bytes>,
    requested: bool,
}

impl Response {
    pub(super) fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<Bytes>> {
        if !self.requested {
            // Full is impossible: each request is consumed before its
            // corresponding chunk is delivered.
            let _ = self.credit.try_send(());
            self.requested = true;
        }
        let chunk = self.chunks.poll_recv(cx);
        if chunk.is_ready() {
            self.requested = false;
        }
        chunk
    }
}

pub(super) struct Upload {
    pub(super) shutdown: Option<oneshot::Receiver<()>>,
    failure: Arc<OnceLock<String>>,
}

impl Upload {
    pub(super) fn error(&self) -> Option<io::Error> {
        self.failure.get().cloned().map(io::Error::other)
    }
}

struct Download {
    credit: mpsc::Receiver<()>,
    chunks: mpsc::Sender<Bytes>,
}

pub(super) fn start(
    mut ws: Ws,
    rx: mpsc::Receiver<Write>,
    response: bool,
    cancel: CancellationToken,
) -> (Arc<Metadata>, Upload, Option<Response>) {
    let metadata = Arc::new(Metadata::from_socket(ws.get_ref().as_ref()));
    let (mut download, response) = if response {
        let (credit, pull) = mpsc::channel(1);
        let (chunks, incoming) = mpsc::channel(1);
        (
            Some(Download {
                credit: pull,
                chunks,
            }),
            Some(Response {
                credit,
                chunks: incoming,
                requested: false,
            }),
        )
    } else {
        (None, None)
    };
    let failure = Arc::new(OnceLock::new());
    let error = failure.clone();
    let (finish, shutdown) = oneshot::channel();
    tokio::spawn(async move {
        let mut writes = rx;
        let mut finish = Some(finish);
        let mut pending = None;
        tokio::select! {
            biased;
            () = cancel.cancelled() => {}
            result = bridge(&mut ws, &mut writes, &mut download, &mut finish, &mut pending) => {
                if let Err(cause) = result {
                    let _ = error.set(format!("Browser dialer: {cause}"));
                    cancel.cancel();
                }
            }
        }
    });
    (
        metadata,
        Upload {
            shutdown: Some(shutdown),
            failure,
        },
        response,
    )
}

async fn bridge(
    ws: &mut Ws,
    writes: &mut mpsc::Receiver<Write>,
    download: &mut Option<Download>,
    finish: &mut Option<oneshot::Sender<()>>,
    pending: &mut Option<oneshot::Sender<Result<(), crate::TransportError>>>,
) -> io::Result<()> {
    let mut sent_end = false;
    let mut received_end = false;
    let mut pull = false;
    while finish.is_some() || !received_end {
        tokio::select! {
            written = writes.recv(), if !sent_end && pending.is_none() => {
                let message = if let Some(write) = written {
                    *pending = Some(write.done);
                    Message::Binary(write.bytes)
                } else {
                    sent_end = true;
                    Message::Text("end".into())
                };
                ws.send(message).await.map_err(io::Error::other)?;
            }
            credit = async {
                match download {
                    Some(download) => download.credit.recv().await,
                    None => std::future::pending().await,
                }
            },
                if download.is_some() && !pull =>
            {
                if credit.is_none() {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                pull = true;
                ws.send(Message::Text("pull".into())).await.map_err(io::Error::other)?;
            }
            message = ws.next() => match message.transpose().map_err(io::Error::other)? {
                Some(Message::Text(text)) if text == "ack" => {
                    if let Some(done) = pending.take() {
                        let _ = done.send(Ok(()));
                    } else if let Some(done) = finish.take_if(|_| sent_end) {
                        let _ = done.send(());
                    } else {
                        return Err(io::Error::other("unexpected acknowledgement"));
                    }
                }
                Some(Message::Text(text)) if text == "end" && !received_end && (download.is_some() || sent_end) => {
                    received_end = true;
                    *download = None;
                }
                Some(Message::Text(text)) if text.len() <= MAX_ERROR && text.starts_with("error: ") => {
                    return Err(io::Error::other(text[7..].to_owned()));
                }
                Some(Message::Binary(data)) if pull && !data.is_empty() && data.len() <= CHUNK => {
                    let target = download.as_ref().ok_or_else(|| io::Error::other("data after response end"))?;
                    target.chunks.try_send(data).map_err(|_| io::Error::other("unexpected response chunk"))?;
                    pull = false;
                }
                Some(Message::Ping(_)) => ws.flush().await.map_err(io::Error::other)?,
                Some(Message::Pong(_)) => {},
                Some(Message::Close(_)) | None => return Err(io::Error::other("stream disconnected")),
                _ => return Err(io::Error::other("unexpected streaming frame")),
            }
        }
    }
    let _ = ws.close(None).await;
    Ok(())
}
