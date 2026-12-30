use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};

use tokio::{io::copy_bidirectional, sync::mpsc, task::JoinSet, time::timeout};
use xrustcore_apps::log::Level;
use xrustcore_buf::IdleTimeout;
use xrustcore_core::{CancellationToken, ComponentResult};
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proxy::{BoxStream, Connector, ProxyError, udp::UdpConnector};
use xrustcore_transport::{PrefixedStream, finalmask::PacketIo};

use crate::{
    dispatch::{Dispatcher, RoutedConnector},
    inbound::InboundConfig,
    log::RuntimeLogger,
};

const MAX_CLIENTS: usize = 256;
const PACKET_QUEUE: usize = 8;
const PACKET_BUFFER: usize = 65_536;

#[derive(Clone)]
pub(crate) struct Dokodemo {
    pub(crate) tcp: bool,
    pub(crate) udp: bool,
    pub(crate) address: Address,
    pub(crate) port: Port,
    pub(crate) dial_timeout: Duration,
    pub(crate) idle_timeout: Duration,
}

impl Dokodemo {
    fn destination(&self, network: Network) -> Destination {
        Destination {
            network,
            address: self.address.clone(),
            port: self.port,
        }
    }

    pub(crate) async fn serve_tcp(
        &self,
        mut stream: BoxStream,
        connector: &RoutedConnector,
    ) -> Result<(), ProxyError> {
        let mut prefix = Vec::new();
        let mut target = timeout(
            self.dial_timeout,
            connector.connect_with_payload(
                self.destination(Network::Tcp),
                &mut stream,
                &mut prefix,
            ),
        )
        .await
        .map_err(|_| ProxyError::Timeout("dokodemo TCP dial"))??;
        copy_bidirectional(
            &mut IdleTimeout::new(PrefixedStream::new(prefix, stream), self.idle_timeout),
            &mut target,
        )
        .await?;
        Ok(())
    }
}

pub(crate) async fn serve_udp(
    socket: PacketIo,
    inbound: Arc<InboundConfig>,
    dispatcher: Arc<Dispatcher>,
    logger: Arc<RuntimeLogger>,
    cancel: CancellationToken,
) -> ComponentResult {
    let protocol = inbound.protocol.snapshot();
    let crate::inbound::Protocol::Dokodemo(config) = protocol.as_ref() else {
        return Err("UDP listener requires dokodemo".into());
    };
    let local = socket.local_addr()?;
    let socket = Arc::new(socket);
    let mut buffer = vec![0; PACKET_BUFFER];
    let mut clients = HashMap::<SocketAddr, mpsc::Sender<Vec<u8>>>::new();
    let mut sessions = JoinSet::new();
    let outcome = loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break Ok(()),
            Some(result) = sessions.join_next() => {
                match result {
                    Ok(source) => {
                        if clients.get(&source).is_some_and(mpsc::Sender::is_closed) {
                            clients.remove(&source);
                        }
                    }
                    Err(error) => {
                        clients.retain(|_, tx| !tx.is_closed());
                        let _ = logger.log(Level::Error, format_args!("inbound {:?} UDP task: {error}", inbound.tag));
                    }
                }
            }
            packet = socket.recv_from(&mut buffer) => {
                let (size, source) = match packet {
                    Ok(packet) => packet,
                    Err(error) => break Err(error.into()),
                };
                inbound.traffic.read(size);
                if let Some(tx) = clients.get(&source).filter(|tx| !tx.is_closed()) {
                    if tx.capacity() > 0 {
                        let _ = tx.try_send(buffer[..size].to_vec());
                    }
                } else if sessions.len() < MAX_CLIENTS {
                    let connector = inbound.connector(dispatcher.clone(), logger.clone(), cancel.clone(), Network::Udp, source, Some(local));
                    let target = config.destination(Network::Udp);
                    let idle = config.idle_timeout;
                    let (tx, rx) = mpsc::channel(PACKET_QUEUE);
                    let _ = tx.try_send(buffer[..size].to_vec());
                    clients.insert(source, tx);
                    let socket = socket.clone();
                    let traffic = inbound.traffic.clone();
                    sessions.spawn(async move {
                        if let Err(error) = relay(&connector, target, idle, &socket, source, rx, traffic).await {
                            let _ = connector.logger.log(Level::Debug, format_args!("inbound {:?} UDP client {source}: {error}", connector.inbound.tag));
                        }
                        source
                    });
                }
            }
        }
    };
    sessions.shutdown().await;
    outcome
}

async fn relay(
    connector: &RoutedConnector,
    target: Destination,
    idle: Duration,
    socket: &PacketIo,
    source: SocketAddr,
    mut packets: mpsc::Receiver<Vec<u8>>,
    traffic: crate::stats::Traffic,
) -> Result<(), ProxyError> {
    // The listener has already enqueued the first datagram.
    let Some(first) = packets.recv().await else {
        return Ok(());
    };
    let Some(session) = timeout(
        idle,
        connector.connect_udp_with_payload(source, target, &first),
    )
    .await
    .map_err(|_| ProxyError::Timeout("dokodemo UDP dial"))??
    else {
        return Ok(());
    };
    timeout(idle, session.send(&first))
        .await
        .map_err(|_| ProxyError::Timeout("dokodemo UDP send"))??;
    let mut reply = vec![0; PACKET_BUFFER];
    loop {
        let packet = async {
            tokio::select! {
                Some(payload) = packets.recv() => session.send(&payload).await,
                result = session.recv_from(&mut reply) => {
                    let (size, _) = result?;
                    traffic.written(socket.send_to(&reply[..size], source).await?);
                    Ok(())
                }
            }
        };
        match timeout(idle, packet).await {
            Ok(result) => result?,
            Err(_) => return Ok(()),
        }
    }
}
