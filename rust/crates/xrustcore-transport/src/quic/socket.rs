//! A Quinn endpoint can be drained while a user still owns a QUIC or H3 stream.
//! Quinn retains both the socket and a writable poller in that case. Make
//! both handles revocable so Listener::close releases the bound port.

use std::{
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex, RwLock, Weak},
    task::{Context, Poll},
};

use quinn::{
    AsyncUdpSocket, Runtime, TokioRuntime, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use tokio::{io::ReadBuf, net::UdpSocket};

use crate::finalmask::{UDP_READ_SIZE, UDP_SIZE, UdpChain};

type Handle = Mutex<Option<Pin<Box<dyn UdpPoller>>>>;

#[derive(Debug)]
pub(super) struct Socket {
    inner: RwLock<Option<Arc<dyn AsyncUdpSocket>>>,
    pollers: Mutex<Vec<Weak<Handle>>>,
}

impl Socket {
    pub(super) fn new(socket: Arc<dyn AsyncUdpSocket>) -> Arc<Self> {
        Arc::new(Self {
            inner: RwLock::new(Some(socket)),
            pollers: Mutex::default(),
        })
    }

    pub(super) fn close(&self) {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        inner.take();
        for poller in self
            .pollers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
        {
            if let Some(handle) = poller.upgrade() {
                handle.lock().unwrap_or_else(|e| e.into_inner()).take();
            }
        }
    }

    fn with<T>(&self, f: impl FnOnce(&Arc<dyn AsyncUdpSocket>) -> T) -> io::Result<T> {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(f)
            .ok_or_else(|| io::ErrorKind::NotConnected.into())
    }
}

pub(super) fn wrap(
    socket: UdpSocket,
    masks: UdpChain,
    client: bool,
) -> io::Result<Arc<dyn AsyncUdpSocket>> {
    if masks.is_empty() {
        return TokioRuntime.wrap_udp_socket(socket.into_std()?);
    }
    Ok(Arc::new(Masked {
        socket: Arc::new(socket),
        masks,
        client,
    }))
}

// Each datagram has its own mask state and framing, so bypass GSO/GRO and
// report a single segment to Quinn. Do not expose keys through Debug.
struct Masked {
    socket: Arc<UdpSocket>,
    masks: UdpChain,
    client: bool,
}

impl std::fmt::Debug for Masked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Masked")
            .field("socket", &self.socket)
            .finish_non_exhaustive()
    }
}

struct Writable {
    socket: Arc<UdpSocket>,
    wait: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>>,
}

impl std::fmt::Debug for Writable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Writable").field(&self.socket).finish()
    }
}

impl UdpPoller for Writable {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let fut = this.wait.get_or_insert_with(|| {
            let socket = this.socket.clone();
            Box::pin(async move { socket.writable().await })
        });
        let result = fut.as_mut().poll(cx);
        if result.is_ready() {
            this.wait = None;
        }
        result
    }
}

impl AsyncUdpSocket for Masked {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable {
            socket: self.socket.clone(),
            wait: None,
        })
    }

    fn try_send(&self, tx: &Transmit<'_>) -> io::Result<()> {
        let mut data = tx.contents.to_vec();
        let extra = self.masks.encode(self.client, tx.destination, &mut data)?;
        for bytes in extra.iter().map(|(b, _)| b).chain(std::iter::once(&data)) {
            let sent = if self.client {
                self.socket.try_send(bytes)?
            } else {
                self.socket.try_send_to(bytes, tx.destination)?
            };
            if sent != bytes.len() {
                return Err(io::ErrorKind::WriteZero.into());
            }
        }
        self.masks.sent(tx.destination);
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let dst = bufs.first_mut().ok_or(io::ErrorKind::InvalidInput)?;
        let info = meta.first_mut().ok_or(io::ErrorKind::InvalidInput)?;
        let mut buf = [0; UDP_READ_SIZE];
        loop {
            let mut out = ReadBuf::new(&mut buf);
            let addr = std::task::ready!(self.socket.poll_recv_from(cx, &mut out))?;
            let n = out.filled().len();
            let Some(len) = self.masks.decode(self.client, addr, &mut buf, n) else {
                continue;
            };
            if len == 0 || len > dst.len() || len > UDP_SIZE {
                continue;
            }
            dst[..len].copy_from_slice(&buf[..len]);
            *info = RecvMeta {
                addr,
                len,
                stride: len,
                ..Default::default()
            };
            return Poll::Ready(Ok(1));
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}

#[derive(Debug)]
struct Poller(Arc<Handle>);

impl UdpPoller for Poller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .as_mut()
            .ok_or(io::ErrorKind::NotConnected)?
            .as_mut()
            .poll_writable(cx)
    }
}

impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        let handle = self
            .with(|socket| {
                let handle = Arc::new(Mutex::new(Some(socket.clone().create_io_poller())));
                let mut list = self.pollers.lock().unwrap_or_else(|e| e.into_inner());
                list.retain(|p| p.strong_count() > 0);
                list.push(Arc::downgrade(&handle));
                handle
            })
            .unwrap_or_default();
        Box::pin(Poller(handle))
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.with(|socket| socket.try_send(transmit))?
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.with(|socket| socket.poll_recv(cx, bufs, meta))?
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.with(|socket| socket.local_addr())?
    }
    fn max_transmit_segments(&self) -> usize {
        self.with(|socket| socket.max_transmit_segments())
            .unwrap_or(1)
    }
    fn max_receive_segments(&self) -> usize {
        self.with(|socket| socket.max_receive_segments())
            .unwrap_or(1)
    }
    fn may_fragment(&self) -> bool {
        self.with(|socket| socket.may_fragment()).unwrap_or(true)
    }
}
