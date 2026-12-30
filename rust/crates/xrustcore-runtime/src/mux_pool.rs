use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::Mutex,
    time::timeout,
};
use xrustcore_core::CancellationToken;
use xrustcore_mux::{
    MuxClient, MuxOptions, MuxSessionError, MuxStream, MuxUdpSocket, XudpProxyUdp443,
};
use xrustcore_net::{Destination, DialOptions};
use xrustcore_proxy::{AsyncStream, BoxStream, ProxyError};
use xrustcore_transport::StreamAddr;

struct Carrier<S> {
    client: MuxClient<S>,
    admitted: u32,
}

type Admission<'a, T> = Pin<Box<dyn Future<Output = Result<T, MuxSessionError>> + Send + 'a>>;

/// One pool per outbound. Serialize admission and dial a single new carrier
/// when all existing ones are full, draining or closed.
pub(crate) struct MuxPool<S> {
    options: MuxOptions,
    max_reuse: u32,
    carriers: Mutex<Vec<Carrier<S>>>,
}

impl<S> MuxPool<S> {
    pub(crate) fn new(max_streams: u32, max_reuse: u32, options: &MuxOptions) -> Self {
        Self {
            options: MuxOptions {
                max_streams: max_streams.min(u32::from(u16::MAX)) as usize,
                ..options.clone()
            },
            max_reuse: if max_reuse == 0 {
                u32::from(u16::MAX)
            } else {
                max_reuse.min(u32::from(u16::MAX))
            },
            carriers: Mutex::default(),
        }
    }

    pub(crate) async fn open_tcp<F>(
        &self,
        target: Destination,
        cancel: &CancellationToken,
        dial: impl FnOnce(MuxOptions) -> F,
    ) -> Result<BoxStream, ProxyError>
    where
        F: Future<Output = Result<MuxClient<S>, ProxyError>>,
    {
        let stream = self
            .open(target, cancel, dial, |client, target| {
                Box::pin(client.open_stream(target))
            })
            .await?;
        Ok(Box::new(LogicalStream(stream)))
    }

    pub(crate) async fn open_udp<F>(
        &self,
        target: Destination,
        global_id: [u8; 8],
        cancel: &CancellationToken,
        dial: impl FnOnce(MuxOptions) -> F,
    ) -> Result<MuxUdpSocket, ProxyError>
    where
        F: Future<Output = Result<MuxClient<S>, ProxyError>>,
    {
        self.open(target, cancel, dial, |client, target| {
            Box::pin(client.open_udp_session_with_global_id(target, global_id))
        })
        .await
    }

    async fn open<T, F>(
        &self,
        target: Destination,
        cancel: &CancellationToken,
        dial: impl FnOnce(MuxOptions) -> F,
        open: impl for<'a> Fn(&'a MuxClient<S>, Destination) -> Admission<'a, T>,
    ) -> Result<T, ProxyError>
    where
        F: Future<Output = Result<MuxClient<S>, ProxyError>>,
    {
        let admission = async {
            let mut carriers = self.carriers.lock().await;
            carriers.retain(|entry| {
                !entry.client.is_closed()
                    && (entry.admitted < self.max_reuse || entry.client.active_streams() != 0)
            });
            for entry in carriers.iter_mut() {
                if entry.admitted >= self.max_reuse
                    || entry.client.active_streams() >= self.options.max_streams
                {
                    continue;
                }
                match open(&entry.client, target.clone()).await {
                    Ok(stream) => {
                        entry.admitted += 1;
                        return Ok(stream);
                    }
                    // No New frame was enqueued. A replacement carrier can
                    // admit the request without replaying application data.
                    Err(_) if entry.client.is_closed() => {}
                    Err(error) => return Err(error.into()),
                }
            }
            let options = self.options.clone().with_cancel(cancel.clone());
            let client = dial(options).await?;
            let stream = open(&client, target).await?;
            carriers.retain(|entry| !entry.client.is_closed());
            carriers.push(Carrier {
                client,
                admitted: 1,
            });
            Ok(stream)
        };
        tokio::select! {
            biased;
            () = cancel.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "mux dial cancelled").into()),
            result = timeout(DialOptions::default().connect_timeout, admission) => {
                result.map_err(|_| ProxyError::Timeout("mux admission"))?
            }
        }
    }

    pub(crate) async fn shutdown(&self) {
        let carriers = std::mem::take(&mut *self.carriers.lock().await);
        for entry in &carriers {
            entry.client.close();
        }
        for entry in carriers {
            entry.client.shutdown().await;
        }
    }
}

pub(crate) struct Multiplex<S> {
    pub(crate) tcp: Option<MuxPool<S>>,
    pub(crate) xudp: Option<MuxPool<S>>,
    pub(crate) options: MuxOptions,
}

impl<S> Multiplex<S> {
    pub(crate) fn udp_pool(
        &self,
        target: &Destination,
    ) -> Result<Option<&MuxPool<S>>, MuxSessionError> {
        let pool = self.xudp.as_ref().or(self.tcp.as_ref());
        if pool.is_none() && !self.options.hray_no_udp_mux {
            return Ok(None);
        }
        if target.port.get() == 443 {
            match self.options.xudp_proxy_udp_443 {
                XudpProxyUdp443::Reject => return Err(MuxSessionError::Udp443Rejected),
                XudpProxyUdp443::Skip => return Ok(None),
                XudpProxyUdp443::Allow => {}
            }
        }
        if self.options.hray_no_udp_mux {
            return Ok(None);
        }
        Ok(pool)
    }

    pub(crate) async fn shutdown(&self) {
        for pool in self.tcp.iter().chain(&self.xudp) {
            pool.shutdown().await;
        }
    }
}

struct LogicalStream(MuxStream);

impl AsyncRead for LogicalStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for LogicalStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl AsyncStream for LogicalStream {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(None)
    }

    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(None)
    }
}
