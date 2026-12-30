use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Duration,
};

use bytes::{Buf, Bytes};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::{self, MissedTickBehavior},
};
use tokio_util::sync::PollSender;

use super::{
    Link, Plan, Reader, StreamAddr, Writer, XmcConfig, bad, custom, field, padding, wire::encode,
};
use crate::{AsyncStream, BoxStream};

const CHUNK: usize = 24 * 1024;
const TICK: Duration = Duration::from_millis(50);

enum Command {
    Data(Bytes),
    Flush(oneshot::Sender<()>),
}

struct Stream {
    peer: Option<StreamAddr>,
    local: Option<StreamAddr>,
    pending: Bytes,
    read: mpsc::Receiver<io::Result<Bytes>>,
    write: PollSender<Command>,
    flushing: Option<oneshot::Receiver<()>>,
    shutdown: Option<oneshot::Receiver<()>>,
    eof: bool,
    dirty: bool,
    driver: JoinHandle<()>,
}

impl Drop for Stream {
    fn drop(&mut self) {
        // Never detach an unfinished handshake. An established stream with
        // unflushed data gets Go Close's one-second final write budget.
        if !self.dirty {
            self.driver.abort();
        }
    }
}

pub(super) async fn start(link: Link, plan: Arc<Plan>, client: bool) -> io::Result<BoxStream> {
    let Link {
        reader,
        writer,
        peer,
        local,
    } = link;
    let (incoming, read) = mpsc::channel(8);
    let (write, outgoing) = mpsc::channel(16);
    let (control, replies) = mpsc::channel(8);
    let (started, startup) = oneshot::channel();
    let (closed, shutdown) = oneshot::channel();
    // Read concurrently with padding, including when both peers selected
    // schedules larger than the socket buffers. A cancelled handshake owns
    // the Stream already and thus also cancels this task.
    let driver = tokio::spawn(async move {
        let read = async {
            tokio::select! {
                r = receive(reader,&plan.config,client,&incoming,control) => r?,
                () = incoming.closed() => return Ok(()),
            }
            // A clean FIN ends just this half. Empty custom payloads never
            // reach the reader, so this is an unambiguous EOF marker.
            let _ = incoming.send(Ok(Bytes::new())).await;
            Ok::<_, io::Error>(())
        };
        let write = async {
            send(writer, &plan.config, client, outgoing, replies, started).await?;
            let _ = closed.send(());
            Ok::<_, io::Error>(())
        };
        let finish = async {
            incoming.closed().await;
            time::sleep(Duration::from_secs(1)).await;
        };
        tokio::select! {
            r = async { tokio::try_join!(read,write) } => {
                if let Err(e) = r { let _ = incoming.send(Err(e)).await; }
            }
            () = finish => {}
        }
    });
    let stream = Stream {
        peer,
        local,
        pending: Bytes::new(),
        read,
        write: PollSender::new(write),
        flushing: None,
        shutdown: Some(shutdown),
        eof: false,
        dirty: false,
        driver,
    };
    startup
        .await
        .map_err(|_| io::ErrorKind::ConnectionAborted)?;
    Ok(Box::new(stream))
}

async fn receive(
    mut reader: Reader,
    config: &XmcConfig,
    client: bool,
    out: &mpsc::Sender<io::Result<Bytes>>,
    control: mpsc::Sender<(u8, Vec<u8>)>,
) -> io::Result<()> {
    loop {
        if reader.io.fill_buf().await?.is_empty() {
            return Ok(());
        }
        let (id, body) = reader.read().await?;
        if id == if client { 1 } else { 2 } {
            let mut input = body.as_slice();
            if field(&mut input)? == config.data_channel.as_bytes() && !input.is_empty() {
                let offset = body.len() - input.len();
                if out
                    .send(Ok(Bytes::from(body).slice(offset..)))
                    .await
                    .is_err()
                {
                    return Ok(());
                }
            }
        } else if client {
            let reply = match id {
                0 => {
                    let name =
                        std::str::from_utf8(field(&mut body.as_slice())?).map_err(|_| bad())?;
                    (1, custom(name, &[0]))
                }
                2 => return Err(io::ErrorKind::ConnectionAborted.into()),
                4 if body.len() == 8 => (4, body),
                5 if body.len() == 4 => (5, body),
                4 | 5 => return Err(bad()),
                _ => continue,
            };
            let _ = control.send(reply).await;
        }
    }
}

async fn send(
    mut writer: Writer,
    config: &XmcConfig,
    client: bool,
    mut rx: mpsc::Receiver<Command>,
    mut replies: mpsc::Receiver<(u8, Vec<u8>)>,
    started: oneshot::Sender<()>,
) -> io::Result<()> {
    let id = if client { 2 } else { 1 };
    padding::run(&mut writer, config, client).await?;
    started.send(()).map_err(|_| io::ErrorKind::BrokenPipe)?;
    let mut tick = time::interval_at(time::Instant::now() + TICK, TICK);
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut keep_alive = 0u64;
    let mut keep = time::interval(Duration::from_secs(15));
    keep.tick().await;
    let mut queue = Vec::new();
    let mut batch = Vec::new();
    let mut reading = true;
    loop {
        let (padding, flush, closing) = tokio::select! {
            _ = tick.tick() => (true, None, false),
            _ = keep.tick(), if !client => {
                keep_alive = keep_alive.wrapping_add(1);
                writer.send(4, &keep_alive.to_be_bytes()).await?;
                continue;
            }
            response = replies.recv(), if reading => {
                let Some((id, data)) = response else { reading=false; continue };
                writer.send(id, &data).await?;
                continue;
            }
            cmd = rx.recv(), if queue.len() <= (4 << 20) - CHUNK => match cmd {
                Some(Command::Data(b)) => { queue.extend_from_slice(&b); continue; }
                Some(Command::Flush(done)) => (false, Some(done), false),
                None => (false, None, true),
            }
        };
        batch.clear();
        for data in queue.chunks(CHUNK) {
            encode(
                &mut batch,
                id,
                &custom(&config.data_channel, data),
                writer.compressed,
            )?;
        }
        queue.clear();
        if padding {
            encode(
                &mut batch,
                id,
                &custom(&config.padding_channel, &[0]),
                writer.compressed,
            )?;
        }
        writer.batch(&mut batch).await?;
        if let Some(done) = flush {
            let _ = done.send(());
        }
        if closing {
            return writer.io.shutdown().await;
        }
    }
}

impl AsyncStream for Stream {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(self.peer.clone())
    }
    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(self.local.clone())
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.eof || out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.pending.is_empty() {
            let Some(data) = ready!(self.read.poll_recv(cx)) else {
                return Poll::Ready(Ok(()));
            };
            self.pending = data?;
            self.eof = self.pending.is_empty();
        }
        let n = out.remaining().min(self.pending.len());
        out.put_slice(&self.pending[..n]);
        self.pending.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl Stream {
    fn command(
        &mut self,
        cx: &mut Context<'_>,
        build: impl FnOnce() -> Command,
    ) -> Poll<io::Result<()>> {
        ready!(self.write.poll_reserve(cx)).map_err(|_| io::ErrorKind::BrokenPipe)?;
        self.write
            .send_item(build())
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        Poll::Ready(Ok(()))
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
        if self.flushing.is_some() {
            ready!(self.as_mut().poll_flush(cx))?;
        }
        let n = buf.len().min(CHUNK);
        ready!(self.command(cx, || Command::Data(Bytes::copy_from_slice(&buf[..n]))))?;
        self.dirty = true;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.dirty {
            return Poll::Ready(Ok(()));
        }
        if self.flushing.is_none() {
            let (done, wait) = oneshot::channel();
            ready!(self.command(cx, || Command::Flush(done)))?;
            self.flushing = Some(wait);
        }
        if let Some(wait) = &mut self.flushing {
            let result = ready!(Pin::new(wait).poll(cx));
            self.flushing = None;
            result.map_err(|_| io::ErrorKind::BrokenPipe)?;
        }
        self.dirty = false;
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        self.write.close();
        if let Some(wait) = &mut self.shutdown {
            let result = ready!(Pin::new(wait).poll(cx));
            self.shutdown = None;
            result.map_err(|_| io::ErrorKind::BrokenPipe)?;
        }
        Poll::Ready(Ok(()))
    }
}
