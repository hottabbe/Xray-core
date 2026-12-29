//! A Quinn endpoint can be drained while a user still owns a RecvStream.
//! Quinn retains both the socket and a writable poller in that case. Make
//! both handles revocable so Listener::close releases the bound port.

use std::{
    io::{self, IoSliceMut},
    net::{SocketAddr, UdpSocket},
    pin::Pin,
    sync::{Arc, Mutex, RwLock, Weak},
    task::{Context, Poll},
};

use quinn::{
    AsyncUdpSocket, Runtime, TokioRuntime, UdpPoller,
    udp::{RecvMeta, Transmit},
};

type Handle = Mutex<Option<Pin<Box<dyn UdpPoller>>>>;

#[derive(Debug)]
pub(super) struct Socket {
    inner: RwLock<Option<Arc<dyn AsyncUdpSocket>>>,
    pollers: Mutex<Vec<Weak<Handle>>>,
}

impl Socket {
    pub(super) fn new(socket: UdpSocket) -> io::Result<Arc<Self>> {
        Ok(Arc::new(Self {
            inner: RwLock::new(Some(TokioRuntime.wrap_udp_socket(socket)?)),
            pollers: Mutex::default(),
        }))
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
