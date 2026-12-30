use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use xrustcore_apps::stats::{Counter, Direction, StatsRegistry, inbound_traffic, outbound_traffic};
use xrustcore_proto::xray::app::policy::system_policy::Stats;
use xrustcore_proxy::{AsyncStream, BoxStream};
use xrustcore_transport::{HysteriaDatagram, HysteriaIdentity, StreamAddr, tls::TlsInfo};

#[derive(Clone)]
pub(crate) struct Traffic {
    read: Option<Arc<Counter>>,
    written: Option<Arc<Counter>>,
}

impl Traffic {
    pub(crate) const fn disabled() -> Self {
        Self {
            read: None,
            written: None,
        }
    }

    pub(crate) fn inbound(stats: Option<&StatsRegistry>, tag: &str, policy: &Stats) -> Self {
        Self {
            read: counter(stats, tag, policy.inbound_uplink, || {
                inbound_traffic(tag, Direction::Uplink)
            }),
            written: counter(stats, tag, policy.inbound_downlink, || {
                inbound_traffic(tag, Direction::Downlink)
            }),
        }
    }

    pub(crate) fn outbound(stats: Option<&StatsRegistry>, tag: &str, policy: &Stats) -> Self {
        Self {
            read: counter(stats, tag, policy.outbound_downlink, || {
                outbound_traffic(tag, Direction::Downlink)
            }),
            written: counter(stats, tag, policy.outbound_uplink, || {
                outbound_traffic(tag, Direction::Uplink)
            }),
        }
    }

    pub(crate) fn wrap(&self, stream: BoxStream) -> BoxStream {
        if self.read.is_none() && self.written.is_none() {
            return stream;
        }
        Box::new(Counted {
            stream,
            traffic: self.clone(),
        })
    }

    pub(crate) fn read(&self, n: usize) {
        if let Some(counter) = &self.read {
            counter.add(n as i64);
        }
    }

    pub(crate) fn written(&self, n: usize) {
        if let Some(counter) = &self.written {
            counter.add(n as i64);
        }
    }
}

fn counter(
    stats: Option<&StatsRegistry>,
    tag: &str,
    enabled: bool,
    name: impl FnOnce() -> String,
) -> Option<Arc<Counter>> {
    let stats = stats?;
    (enabled && !tag.is_empty()).then(|| stats.get_or_register(&name()))
}

struct Counted {
    stream: BoxStream,
    traffic: Traffic,
}

impl AsyncRead for Counted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = result {
            self.traffic.read(buf.filled().len() - before);
        }
        result
    }
}

impl AsyncWrite for Counted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = result {
            self.traffic.written(n);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl AsyncStream for Counted {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        self.stream.peer_addr()
    }

    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        self.stream.local_addr()
    }

    fn tls_info(&self) -> Option<TlsInfo<'_>> {
        self.stream.tls_info()
    }

    fn hysteria_datagram(&self) -> Option<HysteriaDatagram> {
        self.stream.hysteria_datagram()
    }

    fn hysteria_identity(&self) -> Option<&HysteriaIdentity> {
        self.stream.hysteria_identity()
    }
}
