//! Client-side `IpDevice` bridging a `MasqueConn` and the userspace stack.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use async_trait::async_trait;
use tokio::{
    sync::{Mutex, mpsc, watch},
    task::JoinHandle,
};
use xrustcore_mux::CancellationToken;
use xrustcore_transport::{connectip::WriteResult, masque::MasqueConn};
use xrustcore_tun::{DeviceError, IpDevice};

const QUEUE_SIZE: usize = 512;

struct Inner {
    conn: Arc<MasqueConn>,
    incoming_tx: mpsc::Sender<Vec<u8>>,
    incoming_rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    closed_tx: watch::Sender<bool>,
    closed_rx: watch::Receiver<bool>,
    alive: Arc<AtomicBool>,
}

#[derive(Clone)]
pub(crate) struct MasqueDevice {
    inner: Arc<Inner>,
}

impl MasqueDevice {
    pub(crate) fn new(
        conn: Arc<MasqueConn>,
        alive: Arc<AtomicBool>,
    ) -> (Self, mpsc::Sender<Vec<u8>>) {
        let (incoming_tx, incoming_rx) = mpsc::channel(QUEUE_SIZE);
        let (closed_tx, closed_rx) = watch::channel(false);
        let device = Self {
            inner: Arc::new(Inner {
                conn,
                incoming_tx: incoming_tx.clone(),
                incoming_rx: Mutex::new(incoming_rx),
                closed_tx,
                closed_rx,
                alive,
            }),
        };
        (device, incoming_tx)
    }

    pub(crate) fn is_closed(&self) -> bool {
        *self.inner.closed_rx.borrow() || !self.inner.alive.load(Ordering::Acquire)
    }

    pub(crate) fn mark_closed(&self) {
        self.inner.alive.store(false, Ordering::Release);
        self.inner.closed_tx.send_replace(true);
    }

    /// Read IP packets from the CONNECT-IP tunnel into the device queue until
    /// cancellation or a terminal tunnel error.
    pub(crate) fn spawn_reader(&self, cancel: CancellationToken) -> JoinHandle<()> {
        let device = self.clone();
        tokio::spawn(async move {
            let max = device.inner.conn.max_packet_size().clamp(1280, 65535);
            let mut buf = vec![0u8; max];
            loop {
                let result = tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    result = device.inner.conn.read_packet(&mut buf) => result,
                };
                match result {
                    Ok(size) if size > 0 => {
                        let packet = buf[..size].to_vec();
                        let sent = tokio::select! {
                            biased;
                            () = cancel.cancelled() => break,
                            sent = device.inner.incoming_tx.send(packet) => sent,
                        };
                        if sent.is_err() {
                            break;
                        }
                    }
                    Ok(_) => {}
                    Err(error) if error.is_closed() => break,
                    Err(xrustcore_transport::connectip::ConnectIpError::ShortBuffer) => {
                        // Oversized packet was already consumed by the tunnel;
                        // continue reading the stream.
                    }
                    Err(_) => break,
                }
            }
            device.mark_closed();
        })
    }
}

#[async_trait]
impl IpDevice for MasqueDevice {
    async fn read_packet(&self) -> Result<Vec<u8>, DeviceError> {
        let mut rx = self.inner.incoming_rx.lock().await;
        let mut closed = self.inner.closed_rx.clone();
        loop {
            if *closed.borrow() || !self.inner.alive.load(Ordering::Acquire) {
                return Err(DeviceError);
            }
            tokio::select! {
                biased;
                changed = closed.changed() => {
                    if changed.is_err() || *closed.borrow() {
                        return Err(DeviceError);
                    }
                }
                packet = rx.recv() => return packet.ok_or(DeviceError),
            }
        }
    }

    async fn write_packet(&self, packet: &[u8]) -> Result<(), DeviceError> {
        if self.is_closed() {
            return Err(DeviceError);
        }
        match self.inner.conn.write_packet(packet).await {
            Ok(WriteResult::Sent | WriteResult::Dropped) => Ok(()),
            Ok(WriteResult::PacketTooBig(icmp)) => {
                if self.is_closed() {
                    return Err(DeviceError);
                }
                // The local stack shrinks its MSS / fragments on ICMP PTB.
                let _ = self.inner.incoming_tx.try_send(icmp);
                Ok(())
            }
            Err(error) => {
                if error.is_closed() {
                    self.mark_closed();
                }
                Err(DeviceError)
            }
        }
    }

    async fn close(&self) {
        self.mark_closed();
        self.inner.conn.close().await;
    }
}
