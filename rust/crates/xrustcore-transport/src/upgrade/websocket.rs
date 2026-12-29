//! A bounded, full-duplex byte stream over RFC 6455 messages. One driver owns
//! the socket so control frames and heartbeats work even between application reads.

use std::{
    future::pending,
    io,
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll, ready},
    time::Duration,
};

use bytes::Bytes;
use futures_util::{
    SinkExt, StreamExt,
    stream::{SplitSink, SplitStream},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::{Instant, MissedTickBehavior, interval_at, timeout},
};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Error, Message,
        protocol::{CloseFrame, Role, WebSocketConfig, frame::coding::CloseCode},
    },
};
use tokio_util::sync::PollSender;

use super::{Settings, Socket, connect, io_error, with_budget};
use crate::{
    AsyncStream, BoxStream, DialContext, StreamAddr, TransportError,
    tls::{TlsInfo, TlsVersion},
};

const CHUNK: usize = 64 * 1024;
const MAX_MESSAGE: usize = 4 * 1024 * 1024;
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
type Ws = WebSocketStream<Socket>;

struct Metadata {
    peer: Option<StreamAddr>,
    local: Option<StreamAddr>,
    tls: Option<Negotiated>,
}

struct Negotiated {
    version: TlsVersion,
    alpn: Option<Vec<u8>>,
    server_name: Option<String>,
    resumed: bool,
}

impl Metadata {
    fn from_socket(socket: &Socket) -> Self {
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
}

#[derive(Default)]
struct State {
    metadata: OnceLock<Metadata>,
    error: OnceLock<Arc<io::Error>>,
}

impl State {
    fn result(&self) -> io::Result<()> {
        match self.error.get() {
            Some(error) => Err(io::Error::new(error.kind(), Arc::clone(error))),
            None => Ok(()),
        }
    }
}

enum Start {
    Ready(Socket, Role),
    Delayed(Box<(DialContext, Settings)>),
}

enum Outgoing {
    Data(Bytes),
    Flush(oneshot::Sender<()>),
}

struct Stream {
    state: Arc<State>,
    read: mpsc::Receiver<Bytes>,
    buffered: Bytes,
    write: PollSender<Outgoing>,
    dirty: bool,
    flushing: Option<oneshot::Receiver<()>>,
    driver: Option<JoinHandle<()>>,
}

pub(super) fn client(socket: Socket, period: u32) -> BoxStream {
    spawn(Start::Ready(socket, Role::Client), period, Bytes::new())
}

pub(super) fn server(socket: Socket, period: u32, early: Bytes) -> BoxStream {
    spawn(Start::Ready(socket, Role::Server), period, early)
}

pub(super) fn delayed(ctx: DialContext, settings: Settings) -> BoxStream {
    let period = settings.heartbeat;
    spawn(
        Start::Delayed(Box::new((ctx, settings))),
        period,
        Bytes::new(),
    )
}

fn spawn(start: Start, period: u32, buffered: Bytes) -> BoxStream {
    let state = Arc::<State>::default();
    if let Start::Ready(socket, _) = &start {
        state.metadata.get_or_init(|| Metadata::from_socket(socket));
    }
    let (to_app, read) = mpsc::channel(1);
    let (write, mut from_app) = mpsc::channel(2);
    let shared = Arc::clone(&state);
    let driver = tokio::spawn(async move {
        if let Err(e) = run(start, period, &shared, &to_app, &mut from_app).await {
            shared.error.get_or_init(|| Arc::new(e));
        }
    });
    Box::new(Stream {
        state,
        read,
        buffered,
        write: PollSender::new(write),
        dirty: false,
        flushing: None,
        driver: Some(driver),
    })
}

async fn run(
    start: Start,
    period: u32,
    state: &State,
    incoming: &mpsc::Sender<Bytes>,
    outgoing: &mut mpsc::Receiver<Outgoing>,
) -> io::Result<()> {
    let mut first = None;
    let (socket, role) = match start {
        Start::Ready(socket, role) => (socket, role),
        Start::Delayed(params) => {
            let (ctx, settings) = *params;
            let data = tokio::select! {
                biased;
                () = ctx.cancel.cancelled() => return Err(io_error(TransportError::Cancelled)),
                message = outgoing.recv() => match message {
                    Some(Outgoing::Data(data)) => data,
                    _ => return Ok(()), // closed before the first non-empty write
                },
            };
            // Go sends all of the first write or none of it in the header.
            let early = (data.len() <= settings.ed as usize).then_some(data.as_ref());
            let socket = with_budget(&ctx.cancel, ctx.timeout, connect(&ctx, &settings, early))
                .await
                .map_err(io_error)?;
            state
                .metadata
                .get_or_init(|| Metadata::from_socket(&socket));
            if early.is_none() {
                first = Some(data);
            }
            (socket, Role::Client)
        }
    };
    let config = WebSocketConfig::default()
        .read_buffer_size(4096)
        .write_buffer_size(0)
        .max_write_buffer_size(CHUNK * 2)
        .max_frame_size(Some(MAX_MESSAGE))
        .max_message_size(Some(MAX_MESSAGE));
    let ws = Ws::from_raw_socket(socket, role, Some(config)).await;
    let (mut sink, mut source) = ws.split();
    // Neither a full application read queue nor a blocked socket write should
    // stall the opposite direction. Tungstenite queues replies to Ping and Close.
    let peer = tokio::select! {
        result = receive(&mut source, incoming) => Some(result),
        result = send(&mut sink, outgoing, first, period) => {
            result?;
            None
        },
    };
    let mut ws = sink
        .reunite(source)
        .map_err(|_| io::Error::other("WebSocket split mismatch"))?;
    timeout(CLOSE_TIMEOUT, async {
        match peer {
            Some(Ok(close)) => {
                let _ = ws.flush().await;
                let _ = ws.get_mut().shutdown().await;
                if let Some(frame) = close
                    && frame.code != CloseCode::Normal
                {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        format!("WebSocket close {}", u16::from(frame.code)),
                    ));
                }
            }
            Some(Err(error)) => {
                let code = match error {
                    Error::Capacity(_) => CloseCode::Size,
                    Error::Protocol(_) => CloseCode::Protocol,
                    Error::Utf8(_) => CloseCode::Invalid,
                    _ => return Err(ws_error(error)),
                };
                let _ = ws
                    .close(Some(CloseFrame {
                        code,
                        reason: "".into(),
                    }))
                    .await;
                let _ = ws.get_mut().shutdown().await;
                return Err(ws_error(error));
            }
            None => {
                ws.close(Some(CloseFrame {
                    code: CloseCode::Normal,
                    reason: "".into(),
                }))
                .await
                .map_err(ws_error)?;
                ws.get_mut().shutdown().await?;
            }
        }
        Ok(())
    })
    .await?
}

fn ws_error(error: Error) -> io::Error {
    match error {
        Error::Io(error) => error,
        other => io::Error::new(io::ErrorKind::InvalidData, other),
    }
}

async fn receive(
    source: &mut SplitStream<Ws>,
    tx: &mpsc::Sender<Bytes>,
) -> Result<Option<CloseFrame>, Error> {
    while let Some(message) = source.next().await {
        let data = match message? {
            Message::Close(close) => return Ok(close),
            Message::Binary(data) => data,
            Message::Text(text) => text.into(),
            _ => continue,
        };
        if !data.is_empty() && tx.send(data).await.is_err() {
            break;
        }
    }
    Ok(None)
}

async fn send(
    sink: &mut SplitSink<Ws, Message>,
    rx: &mut mpsc::Receiver<Outgoing>,
    first: Option<Bytes>,
    period: u32,
) -> io::Result<()> {
    if let Some(data) = first {
        sink.send(Message::Binary(data)).await.map_err(ws_error)?;
    }
    let mut timer = (period != 0).then(|| {
        let period = Duration::from_secs(period.into());
        let mut timer = interval_at(Instant::now() + period, period);
        timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
        timer
    });
    loop {
        let message = tokio::select! {
            _ = async {
                match &mut timer {
                    Some(timer) => timer.tick().await,
                    None => pending().await,
                }
            } => Message::Ping(Bytes::new()),
            command = rx.recv() => match command {
                Some(Outgoing::Data(data)) => Message::Binary(data),
                Some(Outgoing::Flush(ack)) => {
                    // SinkExt::send has flushed every preceding message.
                    let _ = ack.send(());
                    continue;
                }
                None => return Ok(()),
            },
        };
        sink.send(message).await.map_err(ws_error)?;
    }
}

impl AsyncStream for Stream {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(self.state.metadata.get().and_then(|m| m.peer.clone()))
    }
    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(self.state.metadata.get().and_then(|m| m.local.clone()))
    }
    fn tls_info(&self) -> Option<TlsInfo<'_>> {
        let tls = self.state.metadata.get()?.tls.as_ref()?;
        Some(TlsInfo {
            version: tls.version,
            alpn: tls.alpn.as_deref(),
            server_name: tls.server_name.as_deref(),
            resumed: tls.resumed,
        })
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.buffered.is_empty() {
            let Some(data) = ready!(self.read.poll_recv(cx)) else {
                return Poll::Ready(self.state.result());
            };
            self.buffered = data;
        }
        let n = buf.remaining().min(self.buffered.len());
        buf.put_slice(&self.buffered.split_to(n));
        Poll::Ready(Ok(()))
    }
}

impl Stream {
    fn closed(&self) -> io::Error {
        self.state
            .result()
            .err()
            .unwrap_or_else(|| io::ErrorKind::BrokenPipe.into())
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.write.poll_reserve(cx)).map_err(|_| self.closed())?;
        let n = buf.len().min(CHUNK);
        self.write
            .send_item(Outgoing::Data(Bytes::copy_from_slice(&buf[..n])))
            .map_err(|_| self.closed())?;
        self.dirty = true;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if let Some(ack) = &mut self.flushing {
                let result = ready!(Pin::new(ack).poll(cx));
                self.flushing = None;
                result.map_err(|_| self.closed())?;
            }
            if !self.dirty {
                return Poll::Ready(self.state.result());
            }
            ready!(self.write.poll_reserve(cx)).map_err(|_| self.closed())?;
            let (tx, rx) = oneshot::channel();
            self.write
                .send_item(Outgoing::Flush(tx))
                .map_err(|_| self.closed())?;
            self.flushing = Some(rx);
            self.dirty = false;
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write.abort_send();
        self.write.close();
        if let Some(task) = &mut self.driver {
            let result = ready!(Pin::new(task).poll(cx));
            self.driver = None;
            self.dirty = false;
            self.flushing = None;
            result.map_err(io::Error::other)?;
        }
        Poll::Ready(self.state.result())
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        if let Some(task) = &self.driver {
            task.abort();
        }
    }
}
