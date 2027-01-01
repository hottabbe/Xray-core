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
use xrustcore_proto::xray::transport::internet::tls;
use xrustcore_session::CancellationToken;

use super::{Settings, Socket, connect, io_error, with_budget};
use crate::{
    AsyncStream, BoxStream, DialContext, SecurityType, StreamAddr, TransportError,
    browser_dialer::{self, BrowserDialer, Client},
    http_common::Metadata,
    tls::TlsInfo,
};

const CHUNK: usize = 64 * 1024;
const MAX_MESSAGE: usize = 4 * 1024 * 1024;
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) type Ws = WebSocketStream<BoxStream>;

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
    Ready(Box<Ws>, Option<CancellationToken>),
    Delayed(Box<(DialContext, Settings, Arc<BrowserDialer>)>),
}

enum Outgoing {
    Data(Bytes, bool),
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

pub(crate) fn config() -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(4096)
        .write_buffer_size(0)
        .max_write_buffer_size(CHUNK * 2)
        .max_frame_size(Some(MAX_MESSAGE))
        .max_message_size(Some(MAX_MESSAGE))
}

async fn wire(
    ctx: &DialContext,
    settings: &Settings,
    browser: Option<&Client>,
    early: Option<&[u8]>,
) -> Result<Ws, TransportError> {
    if let Some(browser) = browser {
        let secure = ctx.stream_config.security_type == SecurityType::Tls;
        let server_name = if secure {
            ctx.stream_config
                .security_settings
                .as_ref()
                .ok_or(TransportError::InvalidConfig(
                    "missing WebSocket TLS settings",
                ))?
                .unpack::<tls::Config>()?
                .server_name
        } else {
            String::new()
        };
        let destination = ctx.destination.address.to_string();
        let host = [&settings.host, &server_name, &destination]
            .into_iter()
            .find(|host| !host.is_empty())
            .unwrap_or(&destination);
        let host = browser_dialer::authority(host, ctx.destination.port.get(), secure);
        let scheme = if secure { "wss" } else { "ws" };
        let url = format!("{scheme}://{host}{}", settings.path);
        return browser.websocket(&url, early.unwrap_or_default()).await;
    }
    let socket = connect(ctx, settings, early).await?;
    Ok(Ws::from_raw_socket(Box::new(socket), Role::Client, Some(config())).await)
}

pub(super) async fn open(
    ctx: &DialContext,
    settings: &Settings,
    browser: Option<Client>,
) -> Result<BoxStream, TransportError> {
    let ws = wire(ctx, settings, browser.as_ref(), None).await?;
    let cancel = browser.map(|_| ctx.cancel.clone());
    Ok(spawn(
        Start::Ready(Box::new(ws), cancel),
        settings.heartbeat,
        Bytes::new(),
    ))
}

pub(crate) fn established(ws: Ws, period: u32, cancel: CancellationToken) -> BoxStream {
    spawn(
        Start::Ready(Box::new(ws), Some(cancel)),
        period,
        Bytes::new(),
    )
}

pub(super) async fn server(socket: Socket, period: u32, early: Bytes) -> BoxStream {
    let ws = Ws::from_raw_socket(Box::new(socket), Role::Server, Some(config())).await;
    spawn(Start::Ready(Box::new(ws), None), period, early)
}

pub(super) fn delayed(
    ctx: DialContext,
    settings: Settings,
    browser: Arc<BrowserDialer>,
) -> BoxStream {
    let period = settings.heartbeat;
    spawn(
        Start::Delayed(Box::new((ctx, settings, browser))),
        period,
        Bytes::new(),
    )
}

fn spawn(start: Start, period: u32, buffered: Bytes) -> BoxStream {
    let state = Arc::<State>::default();
    if let Start::Ready(ws, _) = &start {
        state
            .metadata
            .get_or_init(|| Metadata::from_socket(ws.get_ref().as_ref()));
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
    let (ws, cancel) = match start {
        Start::Ready(ws, cancel) => (*ws, cancel),
        Start::Delayed(params) => {
            let (ctx, settings, dialer) = *params;
            let (data, complete) = tokio::select! {
                biased;
                () = ctx.cancel.cancelled() => return Err(io_error(TransportError::Cancelled)),
                message = outgoing.recv() => match message {
                    Some(Outgoing::Data(data, complete)) => (data, complete),
                    _ => return Ok(()), // closed before the first non-empty write
                },
            };
            // Go sends all of the first write or none of it in the header.
            let early = (complete && data.len() <= settings.ed as usize).then_some(data.as_ref());
            let (ws, browser) = with_budget(&ctx.cancel, ctx.timeout, async {
                let browser = dialer.client().await;
                let ws = wire(&ctx, &settings, browser.as_ref(), early).await?;
                Ok((ws, browser.is_some()))
            })
            .await
            .map_err(io_error)?;
            state
                .metadata
                .get_or_init(|| Metadata::from_socket(ws.get_ref().as_ref()));
            if early.is_none() {
                first = Some(data);
            }
            (ws, browser.then_some(ctx.cancel))
        }
    };
    let (mut sink, mut source) = ws.split();
    // Neither a full application read queue nor a blocked socket write should
    // stall the opposite direction. Tungstenite queues replies to Ping and Close.
    let peer = tokio::select! {
        result = receive(&mut source, incoming) => Some(result),
        result = send(&mut sink, outgoing, first, period) => {
            result?;
            None
        },
        () = async {
            match &cancel {
                Some(cancel) => cancel.cancelled().await,
                None => pending().await,
            }
        } => return Err(io::ErrorKind::ConnectionAborted.into()),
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
                        format!("WebSocket close {} {}", u16::from(frame.code), frame.reason)
                            .trim_end()
                            .to_owned(),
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
                Some(Outgoing::Data(data, _)) => Message::Binary(data),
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
        self.state.metadata.get()?.tls_info()
    }
    fn original_destination(&self) -> Option<xrustcore_net::Destination> {
        self.state.metadata.get()?.original.clone()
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
            .send_item(Outgoing::Data(
                Bytes::copy_from_slice(&buf[..n]),
                n == buf.len(),
            ))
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
