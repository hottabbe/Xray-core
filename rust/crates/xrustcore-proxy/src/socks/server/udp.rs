use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite},
    net::UdpSocket,
    sync::mpsc,
    task::JoinSet,
    time::{Instant, sleep, timeout_at},
};
use xrustcore_mux::CancellationToken;
use xrustcore_net::{Address, Destination};
use xrustcore_transport::StreamAddr;

use super::{ProxyError, Socks5ReplyCode, SocksUdpConfig, UdpConnector, send_reply, timed};
use crate::socks::{MAX_UDP_PACKET_SIZE, decode_udp_packet, encode_udp_packet};
use crate::udp::UdpSession;

const MAX_TARGETS: usize = 16;
const FLOW_QUEUE: usize = 4;
const REPLY_QUEUE: usize = 16;

pub(super) async fn associate(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    connector: Arc<dyn UdpConnector>,
    options: SocksUdpConfig,
    handshake_timeout: Duration,
    request: Destination,
) -> Result<(), ProxyError> {
    let mut local = options.local;
    local.set_port(0);
    let bind = async {
        let socket = UdpSocket::bind(local).await?;
        let addr = socket.local_addr()?;
        Ok::<_, std::io::Error>((socket, addr))
    }
    .await;
    let (code, addr) = bind
        .as_ref()
        .map_or((Socks5ReplyCode::GeneralFailure, None), |(_, addr)| {
            (Socks5ReplyCode::Success, Some(StreamAddr::Ip(*addr)))
        });
    timed(
        handshake_timeout,
        "SOCKS reply",
        send_reply(stream, code, addr),
    )
    .await?;
    let (socket, _) = bind?;
    let (ip, port) = match request.address {
        Address::Ipv4(ip) if !ip.is_unspecified() => (ip.into(), request.port.get()),
        Address::Ipv6(ip) if !ip.is_unspecified() => (ip.into(), request.port.get()),
        _ => (options.peer.ip(), 0),
    };
    let mut control = [0; 256];
    let control = async {
        while stream.read(&mut control).await? != 0 {}
        Ok(())
    };
    let mut workers = JoinSet::new();
    let outcome = tokio::select! {
        biased;
        result = control => result,
        result = relay(socket, connector, SocketAddr::new(ip.to_canonical(), port), options.idle_timeout, &mut workers) => result,
    };
    workers.shutdown().await;
    outcome
}

async fn relay(
    socket: UdpSocket,
    connector: Arc<dyn UdpConnector>,
    expected: SocketAddr,
    idle_timeout: Duration,
    workers: &mut JoinSet<()>,
) -> Result<(), ProxyError> {
    let mut client = None;
    let mut association: Option<mpsc::Sender<(Destination, Vec<u8>)>> = None;
    let (replies, mut responses) = mpsc::channel::<Vec<u8>>(REPLY_QUEUE);
    let mut wire = vec![0; MAX_UDP_PACKET_SIZE + 1];
    let idle = sleep(idle_timeout);
    tokio::pin!(idle);
    loop {
        tokio::select! {
            () = &mut idle => return Ok(()),
            Some(_) = workers.join_next() => {}
            Some(response) = responses.recv() => {
                if let Some(client) = client {
                    match timeout_at(idle.deadline(), socket.send_to(&response, client)).await {
                        Ok(Ok(size)) => {
                            connector.inbound_datagram(false, size);
                            idle.as_mut().reset(Instant::now() + idle_timeout);
                        }
                        Ok(Err(_)) => {}
                        Err(_) => return Ok(()),
                    }
                }
            }
            packet = socket.recv_from(&mut wire) => {
                let (size, source) = packet?;
                if source.ip().to_canonical() != expected.ip()
                    || (expected.port() != 0 && source.port() != expected.port())
                    || client.is_some_and(|client| client != source)
                {
                    continue;
                }
                connector.inbound_datagram(true, size);
                let packet = &wire[..size];
                if !packet.starts_with(&[0, 0]) {
                    continue;
                }
                let Ok((target, payload)) = decode_udp_packet(packet) else {
                    continue;
                };
                client = Some(source);
                idle.as_mut().reset(Instant::now() + idle_timeout);
                if let Some(tx) = association.as_ref().filter(|tx| !tx.is_closed()) {
                    if tx.capacity() > 0 {
                        let _ = tx.try_send((target, payload.to_vec()));
                    }
                } else {
                    let (tx, rx) = mpsc::channel(FLOW_QUEUE);
                    let _ = tx.try_send((target, payload.to_vec()));
                    workers.spawn(association_worker(
                        connector.clone(),
                        source,
                        rx,
                        replies.clone(),
                        idle_timeout,
                    ));
                    association = Some(tx);
                }
            }
        }
    }
}

/// One outbound link per SOCKS UDP association, mirroring Go's
/// `routing.UDPDispatcher`: target changes reuse the same link when the
/// session supports it (XUDP/mux), and otherwise open isolated secondary
/// sessions without rebinding the primary association.
async fn association_worker(
    connector: Arc<dyn UdpConnector>,
    source: SocketAddr,
    mut commands: mpsc::Receiver<(Destination, Vec<u8>)>,
    replies: mpsc::Sender<Vec<u8>>,
    idle_timeout: Duration,
) {
    let Some((initial_target, first_payload)) = commands.recv().await else {
        return;
    };
    let Ok(Ok(Some(session))) = tokio::time::timeout(
        idle_timeout,
        connector.connect_udp_with_payload(source, initial_target.clone(), &first_payload),
    )
    .await
    else {
        return;
    };
    let session: Arc<dyn UdpSession> = Arc::from(session);
    if !matches!(
        tokio::time::timeout(
            idle_timeout,
            session.send_to(&initial_target, &first_payload),
        )
        .await,
        Ok(Ok(()))
    ) {
        return;
    }

    struct Secondary {
        session: Arc<dyn UdpSession>,
        cancel: CancellationToken,
        task: tokio::task::JoinHandle<()>,
    }
    struct SecondaryGuard {
        entries: HashMap<Destination, Secondary>,
    }
    impl Drop for SecondaryGuard {
        fn drop(&mut self) {
            for entry in self.entries.values() {
                entry.cancel.cancel();
                entry.task.abort();
            }
        }
    }
    let mut guard = SecondaryGuard {
        entries: HashMap::new(),
    };
    let mut targets = 1usize;
    let mut reply_buffer = vec![0u8; MAX_UDP_PACKET_SIZE + 1];
    loop {
        tokio::select! {
            biased;
            command = commands.recv() => {
                let Some((target, payload)) = command else { break };
                if target == initial_target || session.supports_target_change() {
                    if !matches!(
                        tokio::time::timeout(idle_timeout, session.send_to(&target, &payload)).await,
                        Ok(Ok(()))
                    ) {
                        break;
                    }
                    continue;
                }
                if let Some(entry) = guard.entries.get(&target) {
                    if matches!(
                        tokio::time::timeout(idle_timeout, entry.session.send_to(&target, &payload)).await,
                        Ok(Ok(()))
                    ) {
                        continue;
                    }
                    if let Some(entry) = guard.entries.remove(&target) {
                        entry.cancel.cancel();
                        entry.task.abort();
                        let _ = entry.task.await;
                        targets = targets.saturating_sub(1);
                    }
                    continue;
                }
                if targets >= MAX_TARGETS {
                    continue;
                }
                let Ok(Ok(Some(extra))) = tokio::time::timeout(
                    idle_timeout,
                    connector.connect_udp_with_payload(source, target.clone(), &payload),
                )
                .await
                else {
                    continue;
                };
                let extra: Arc<dyn UdpSession> = Arc::from(extra);
                let cancel = CancellationToken::new();
                let task = spawn_reply_reader(Arc::clone(&extra), replies.clone(), cancel.clone());
                if matches!(
                    tokio::time::timeout(idle_timeout, extra.send_to(&target, &payload)).await,
                    Ok(Ok(()))
                ) {
                    guard.entries.insert(
                        target,
                        Secondary {
                            session: extra,
                            cancel,
                            task,
                        },
                    );
                    targets += 1;
                } else {
                    cancel.cancel();
                    task.abort();
                    let _ = task.await;
                }
            }
            result = session.recv_from(&mut reply_buffer) => {
                match result {
                    Ok((size, from)) => {
                        let mut wire = Vec::new();
                        if let Some(payload) = reply_buffer.get(..size)
                            && encode_udp_packet(&from, payload, &mut wire).is_ok()
                        {
                            let _ = replies.try_send(wire);
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }
    for (_, entry) in guard.entries.drain() {
        entry.cancel.cancel();
        entry.task.abort();
        let _ = entry.task.await;
    }
}

fn spawn_reply_reader(
    session: Arc<dyn UdpSession>,
    replies: mpsc::Sender<Vec<u8>>,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut buffer = vec![0u8; MAX_UDP_PACKET_SIZE + 1];
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                result = session.recv_from(&mut buffer) => match result {
                    Ok((size, from)) => {
                        let mut wire = Vec::new();
                        if let Some(payload) = buffer.get(..size)
                            && encode_udp_packet(&from, payload, &mut wire).is_ok()
                        {
                            let _ = replies.try_send(wire);
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    })
}
