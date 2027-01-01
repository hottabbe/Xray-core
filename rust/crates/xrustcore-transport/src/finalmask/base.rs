//! FinalMask's base dialer. Masks that own the dial (TURN, XDNS, UDPHop)
//! must use the same redirect for their own endpoints and reconnects.

use std::{io, net::SocketAddr, sync::Arc};

use bytes::Bytes;
use tokio::net::UdpSocket;
use xrustcore_net::{Address, Destination, DialOptions};
use xrustcore_session::CancellationToken;

use super::udp::{Completion, Tunnel};
use crate::{BoxStream, DialContext, DialerProxy, TransportError, raw, stream::with_budget};

#[derive(Clone, Default)]
pub(crate) struct BaseDialer {
    options: DialOptions,
    proxy: Option<(String, Arc<dyn DialerProxy>, CancellationToken)>,
}

impl BaseDialer {
    pub(super) fn new(ctx: &DialContext) -> Result<Self, TransportError> {
        let proxy = match ctx.proxy_tag() {
            Some(tag) => Some((
                tag.to_owned(),
                ctx.proxy_dialer
                    .clone()
                    .ok_or_else(|| TransportError::UnsupportedDialerProxy(tag.to_owned()))?,
                ctx.cancel.clone(),
            )),
            None => None,
        };
        Ok(Self {
            options: DialOptions {
                connect_timeout: ctx.timeout,
                address_family: ctx.address_family,
                domain_strategy: ctx.resolve_strategy,
                source_ip: ctx.source_ip.filter(|_| proxy.is_none()),
                socket: raw::dial_socket_options(ctx.stream_config.sockopt.as_ref())?,
                diagnostics: ctx.diagnostics.clone(),
                ..Default::default()
            },
            proxy,
        })
    }

    pub(super) fn socket_options(&self) -> &DialOptions {
        &self.options
    }

    pub(super) async fn dial_tcp(&self, dest: &Destination) -> Result<BoxStream, TransportError> {
        match &self.proxy {
            Some((tag, hook, cancel)) => {
                with_budget(
                    cancel,
                    self.options.connect_timeout,
                    hook.dial_proxy(tag, dest.clone(), cancel.clone()),
                )
                .await
            }
            None => Ok(Box::new(self.options.dial_tcp(dest).await?)),
        }
    }

    pub(super) async fn dial_udp(&self, dest: &Destination) -> Result<BaseUdp, TransportError> {
        let Some((tag, hook, cancel)) = &self.proxy else {
            return Ok(BaseUdp::Direct(self.options.dial_udp(dest).await?));
        };
        // A connected link has no socket addresses. As for XDNS, give
        // Quinn and the mask state a stable peer without leaking a local
        // lookup of an AsIs domain. Only the original dest goes on the wire.
        let ip = match dest.address {
            Address::Ipv4(ip) => ip.into(),
            Address::Ipv6(ip) => ip.into(),
            Address::Domain(_) => std::net::Ipv4Addr::LOCALHOST.into(),
            Address::Unix(_) => return Err(TransportError::InvalidConfig("Unix UDP peer")),
        };
        let peer = SocketAddr::new(ip, dest.port.get());
        let local = if peer.is_ipv4() {
            ([0; 4], 0).into()
        } else {
            ([0; 8], 0).into()
        };
        let link = with_budget(
            cancel,
            self.options.connect_timeout,
            hook.dial_proxy_udp(tag, dest.clone(), cancel.clone()),
        )
        .await?;
        // Drive each direction independently: cancelling a framed stream
        // read whenever a packet is written can lose a partial frame.
        let tunnel = Tunnel::spawn_proxy(local, Some(peer), move |mut rx, tx| async move {
            let upload = async {
                while let Some(((packet, _), completion)) = rx.recv().await {
                    let result = link.send(&packet).await;
                    match completion {
                        Completion::Report(done) => {
                            let _ = done.send(result.map(|()| packet.len()));
                        }
                        // Nonblocking callers cannot observe a late error.
                        Completion::Queued { noise: false } if result.is_err() => break,
                        Completion::Queued { .. } => {}
                    }
                }
            };
            let download = async {
                let mut buf = vec![0; 65536];
                while let Ok(n) = link.recv(&mut buf).await {
                    let Some(data) = buf.get(..n) else { break };
                    if tx.send((Bytes::copy_from_slice(data), peer)).await.is_err() {
                        break;
                    }
                }
            };
            tokio::select! { () = upload => (), () = download => () }
        });
        Ok(BaseUdp::Proxy(tunnel, dest.clone()))
    }
}

pub(super) enum BaseUdp {
    Direct(UdpSocket),
    Proxy(Tunnel, Destination),
}

impl BaseUdp {
    pub(super) fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Direct(s) => s.local_addr(),
            Self::Proxy(t, _) => Ok(t.local),
        }
    }

    pub(super) fn peer_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Direct(s) => s.peer_addr(),
            Self::Proxy(t, _) => t.peer.ok_or_else(|| io::ErrorKind::NotConnected.into()),
        }
    }

    pub(super) async fn writable(&self) -> io::Result<()> {
        match self {
            Self::Direct(s) => s.writable().await,
            Self::Proxy(t, _) => t.writable().await,
        }
    }

    pub(super) async fn send(&self, data: &[u8]) -> io::Result<usize> {
        match self {
            Self::Direct(s) => s.send(data).await,
            Self::Proxy(t, _) => t.send(data, None).await,
        }
    }

    pub(super) fn try_send(&self, data: &[u8], noise: bool) -> io::Result<usize> {
        match self {
            Self::Direct(s) => s.try_send(data),
            Self::Proxy(t, _) => t.try_send(data, self.peer_addr()?, noise),
        }
    }

    pub(super) async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Direct(s) => s.recv(buf).await,
            Self::Proxy(t, _) => std::future::poll_fn(|cx| t.inbox.poll_recv(cx, buf))
                .await
                .map(|p| p.0),
        }
    }

    pub(super) fn poll_recv_from(
        &self,
        cx: &mut std::task::Context<'_>,
        buf: &mut [u8],
    ) -> std::task::Poll<io::Result<(usize, SocketAddr)>> {
        match self {
            Self::Direct(s) => {
                let mut out = tokio::io::ReadBuf::new(buf);
                s.poll_recv_from(cx, &mut out)
                    .map_ok(|addr| (out.filled().len(), addr))
            }
            Self::Proxy(t, _) => t.inbox.poll_recv(cx, buf),
        }
    }
}
