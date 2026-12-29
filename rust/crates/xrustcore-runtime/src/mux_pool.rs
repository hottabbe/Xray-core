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
use xrustcore_net::{Destination, DialOptions};
use xrustcore_proxy::{
    AsyncStream, BoxStream, ProxyError,
    vless::{MuxOptions, MuxStream, mux::OptimisticMuxClient},
};
use xrustcore_transport::StreamAddr;

struct Carrier {
    client: OptimisticMuxClient,
    admitted: u32,
}

/// One pool per outbound. Serialize admission and dial a single new carrier
/// when all existing ones are full, draining or closed.
pub(crate) struct MuxPool {
    max_streams: usize,
    max_reuse: u32,
    carriers: Mutex<Vec<Carrier>>,
}

impl MuxPool {
    pub(crate) fn new(max_streams: u32, max_reuse: u32) -> Self {
        Self {
            max_streams: max_streams.min(u32::from(u16::MAX)) as usize,
            max_reuse: max_reuse.min(u32::from(u16::MAX)),
            carriers: Mutex::default(),
        }
    }

    pub(crate) async fn open<F>(
        &self,
        target: Destination,
        cancel: &CancellationToken,
        dial: impl FnOnce(MuxOptions) -> F,
    ) -> Result<BoxStream, ProxyError>
    where
        F: Future<Output = Result<OptimisticMuxClient, ProxyError>>,
    {
        let admission = async {
            let mut carriers = self.carriers.lock().await;
            carriers.retain(|entry| {
                !entry.client.is_closed()
                    && (entry.admitted < self.max_reuse || entry.client.active_streams() != 0)
            });
            for entry in carriers.iter_mut() {
                if entry.admitted >= self.max_reuse
                    || entry.client.active_streams() >= self.max_streams
                {
                    continue;
                }
                match entry.client.open_stream(target.clone()).await {
                    Ok(stream) => {
                        entry.admitted += 1;
                        return Ok(Box::new(LogicalStream(stream)) as BoxStream);
                    }
                    // No New frame was enqueued. A replacement carrier can
                    // admit the request without replaying application data.
                    Err(_) if entry.client.is_closed() => {}
                    Err(error) => return Err(error.into()),
                }
            }
            let options = MuxOptions {
                max_streams: self.max_streams,
                ..MuxOptions::client_default().with_cancel(cancel.clone())
            };
            let client = dial(options).await?;
            let stream = client.open_stream(target).await?;
            carriers.retain(|entry| !entry.client.is_closed());
            carriers.push(Carrier {
                client,
                admitted: 1,
            });
            Ok(Box::new(LogicalStream(stream)) as BoxStream)
        };
        tokio::select! {
            biased;
            () = cancel.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "VLESS Mux dial cancelled").into()),
            result = timeout(DialOptions::default().connect_timeout, admission) => {
                result.map_err(|_| ProxyError::Timeout("VLESS Mux admission"))?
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
