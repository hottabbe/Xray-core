use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite},
    net::UdpSocket,
    sync::mpsc,
    task::JoinSet,
    time::{Instant, sleep, timeout_at},
};
use xrustcore_net::{Address, Destination};
use xrustcore_transport::StreamAddr;

use super::{ProxyError, Socks5ReplyCode, SocksUdpConfig, UdpConnector, send_reply, timed};
use crate::socks::{MAX_UDP_PACKET_SIZE, decode_udp_packet, encode_udp_packet};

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
    let mut flows = HashMap::<Destination, mpsc::Sender<Vec<u8>>>::new();
    let (replies, mut responses) = mpsc::channel::<Vec<u8>>(REPLY_QUEUE);
    let mut wire = vec![0; MAX_UDP_PACKET_SIZE + 1];
    let idle = sleep(idle_timeout);
    tokio::pin!(idle);
    loop {
        tokio::select! {
            () = &mut idle => return Ok(()),
            Some(_) = workers.join_next() => {
                flows.retain(|_, sender| !sender.is_closed());
            }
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
                if let Some(tx) = flows.get(&target).filter(|tx| !tx.is_closed()) {
                    if tx.capacity() > 0 {
                        let _ = tx.try_send(payload.to_vec());
                    }
                } else if workers.len() < MAX_TARGETS {
                    let (tx, rx) = mpsc::channel(FLOW_QUEUE);
                    let _ = tx.try_send(payload.to_vec());
                    workers.spawn(flow(connector.clone(), source, target.clone(), rx, replies.clone(), idle_timeout));
                    flows.insert(target, tx);
                }
            }
        }
    }
}

async fn flow(
    connector: Arc<dyn UdpConnector>,
    source: SocketAddr,
    target: Destination,
    mut packets: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::Sender<Vec<u8>>,
    idle_timeout: Duration,
) {
    // The association queues the first datagram before spawning this flow.
    let Some(first) = packets.recv().await else {
        return;
    };
    let Ok(Ok(Some(session))) = tokio::time::timeout(
        idle_timeout,
        connector.connect_udp_with_payload(source, target, &first),
    )
    .await
    else {
        return;
    };
    if !matches!(
        tokio::time::timeout(idle_timeout, session.send(&first)).await,
        Ok(Ok(()))
    ) {
        return;
    }
    let mut reply = vec![0; MAX_UDP_PACKET_SIZE + 1];
    loop {
        let activity = async {
            tokio::select! {
                Some(payload) = packets.recv() => session.send(&payload).await,
                result = session.recv_from(&mut reply) => {
                    let (size, from) = result?;
                    let mut wire = Vec::new();
                    if let Some(payload) = reply.get(..size)
                        && encode_udp_packet(&from, payload, &mut wire).is_ok()
                    {
                        let _ = replies.try_send(wire);
                    }
                    Ok(())
                }
            }
        };
        if !matches!(
            tokio::time::timeout(idle_timeout, activity).await,
            Ok(Ok(()))
        ) {
            return;
        }
    }
}
