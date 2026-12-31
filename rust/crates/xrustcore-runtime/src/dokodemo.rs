use std::{collections::HashMap, io, net::SocketAddr, sync::Arc, time::Duration};

use tokio::{io::copy_bidirectional, net::UdpSocket, sync::mpsc, task::JoinSet, time::timeout};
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
    pub(crate) address: Option<Address>,
    pub(crate) port: Port,
    pub(crate) follow_redirect: bool,
    pub(crate) port_map: HashMap<String, (Option<Address>, Option<Port>)>,
    pub(crate) dial_timeout: Duration,
    pub(crate) idle_timeout: Duration,
}

impl Dokodemo {
    fn fallback_destination(&self, network: Network) -> Option<Destination> {
        let address = self.address.clone()?;
        Some(Destination {
            network,
            address,
            port: self.port,
        })
    }

    fn non_redirect_destination(
        &self,
        network: Network,
        local_port: Option<Port>,
    ) -> Option<Destination> {
        let mut address = self.address.clone()?;
        let mut port = self.port;
        if port.get() == 0 {
            port = local_port?;
        }
        if let Some(local_port) = local_port
            && let Some((mapped_address, mapped_port)) =
                self.port_map.get(&local_port.get().to_string())
        {
            if let Some(mapped_address) = mapped_address {
                address = mapped_address.clone();
            }
            if let Some(mapped_port) = mapped_port {
                port = *mapped_port;
            }
        }
        Some(Destination {
            network,
            address,
            port,
        })
    }

    fn local_port(connector: &RoutedConnector) -> Option<Port> {
        connector
            .inbound
            .local
            .as_ref()
            .or(connector.inbound.gateway.as_ref())
            .map(|destination| destination.port)
    }

    fn tcp_target(&self, connector: &RoutedConnector) -> Option<Destination> {
        if self.follow_redirect {
            if let Some(original) = &connector.original_destination {
                return Some(Destination {
                    network: Network::Tcp,
                    address: original.address.clone(),
                    port: original.port,
                });
            }
            let name = &connector.inbound.mitm.server_name;
            if !name.is_empty() {
                return Some(Destination {
                    network: Network::Tcp,
                    address: Address::Domain(name.clone()),
                    port: self.port,
                });
            }
            return self.fallback_destination(Network::Tcp);
        }
        self.non_redirect_destination(Network::Tcp, Self::local_port(connector))
    }

    fn udp_target(
        &self,
        original: Option<Destination>,
        local_port: Port,
    ) -> Option<(Destination, bool)> {
        if self.follow_redirect {
            if let Some(original) = original.filter(|target| target.port.get() != 0) {
                return Some((
                    Destination {
                        network: Network::Udp,
                        address: original.address,
                        port: original.port,
                    },
                    true,
                ));
            }
            return self
                .fallback_destination(Network::Udp)
                .map(|target| (target, false));
        }
        self.non_redirect_destination(Network::Udp, Some(local_port))
            .map(|target| (target, false))
    }

    pub(crate) async fn serve_tcp(
        &self,
        mut stream: BoxStream,
        connector: &RoutedConnector,
    ) -> Result<(), ProxyError> {
        let target = self.tcp_target(connector).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "unable to get destination")
        })?;
        let mut prefix = Vec::new();
        let mut upstream = timeout(
            self.dial_timeout,
            connector.connect_with_payload(target, &mut stream, &mut prefix),
        )
        .await
        .map_err(|_| ProxyError::Timeout("dokodemo TCP dial"))??;
        copy_bidirectional(
            &mut IdleTimeout::new(PrefixedStream::new(prefix, stream), self.idle_timeout),
            &mut upstream,
        )
        .await?;
        Ok(())
    }
}

fn target_socket_addr(destination: &Destination) -> Option<SocketAddr> {
    match &destination.address {
        Address::Ipv4(ip) => Some(SocketAddr::new((*ip).into(), destination.port.get())),
        Address::Ipv6(ip) => Some(SocketAddr::new((*ip).into(), destination.port.get())),
        _ => None,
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
    let local_port = Port::new(local.port());
    let receive_original = config.follow_redirect
        || inbound
            .stream
            .sockopt
            .as_ref()
            .is_some_and(|socket| socket.receive_original_dest_address);
    let mark = inbound
        .stream
        .sockopt
        .as_ref()
        .map_or(0, |socket| socket.mark as u32);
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
            packet = async {
                if receive_original {
                    socket.recv_from_original(&mut buffer).await
                } else {
                    socket
                        .recv_from(&mut buffer)
                        .await
                        .map(|(size, source)| (size, source, None))
                }
            } => {
                let (size, source, original) = match packet {
                    Ok(packet) => packet,
                    Err(error) => break Err(error.into()),
                };
                inbound.traffic.read(size);
                if let Some(tx) = clients.get(&source).filter(|tx| !tx.is_closed()) {
                    if tx.capacity() > 0 {
                        let _ = tx.try_send(buffer[..size].to_vec());
                    }
                } else if sessions.len() < MAX_CLIENTS {
                    let Some((target, destination_overridden)) =
                        config.udp_target(original, local_port)
                    else {
                        let _ = logger.log(
                            Level::Debug,
                            format_args!("inbound {:?} dokodemo: unable to get destination for UDP client {source}", inbound.tag),
                        );
                        continue;
                    };
                    let mut connector = inbound.connector(
                        dispatcher.clone(),
                        logger.clone(),
                        cancel.clone(),
                        Network::Udp,
                        source,
                        Some(local),
                    );
                    connector.original_destination = Some(target.clone());
                    let idle = config.idle_timeout;
                    let (tx, rx) = mpsc::channel(PACKET_QUEUE);
                    let _ = tx.try_send(buffer[..size].to_vec());
                    clients.insert(source, tx);
                    let socket = socket.clone();
                    let traffic = inbound.traffic.clone();
                    sessions.spawn(async move {
                        let fake = if destination_overridden {
                            match target_socket_addr(&target) {
                                Some(address) => match xrustcore_net::bind_transparent_udp(address, mark).await {
                                    Ok(socket) => Some(socket),
                                    Err(error) => {
                                        let _ = connector.logger.log(
                                            Level::Debug,
                                            format_args!("inbound {:?} dokodemo UDP transparent socket {address}: {error}", connector.inbound.tag),
                                        );
                                        return source;
                                    }
                                },
                                None => None,
                            }
                        } else {
                            None
                        };
                        if let Err(error) = relay(
                            &connector,
                            target,
                            idle,
                            &socket,
                            fake.as_ref(),
                            source,
                            rx,
                            traffic,
                        )
                        .await
                        {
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

#[allow(clippy::too_many_arguments)]
async fn relay(
    connector: &RoutedConnector,
    target: Destination,
    idle: Duration,
    socket: &PacketIo,
    fake: Option<&UdpSocket>,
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
                    let sent = if let Some(fake) = fake {
                        fake.send_to(&reply[..size], source).await?
                    } else {
                        socket.send_to(&reply[..size], source).await?
                    };
                    traffic.written(sent);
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

#[cfg(test)]
mod tests {
    use super::*;

    fn config(follow_redirect: bool, port: u16) -> Dokodemo {
        Dokodemo {
            tcp: true,
            udp: true,
            address: Some(Address::Ipv4(std::net::Ipv4Addr::LOCALHOST)),
            port: Port::new(port),
            follow_redirect,
            port_map: HashMap::from([(
                "1000".to_owned(),
                (
                    Some(Address::Ipv4(std::net::Ipv4Addr::new(127, 0, 0, 2))),
                    Some(Port::new(2000)),
                ),
            )]),
            dial_timeout: Duration::from_secs(1),
            idle_timeout: Duration::from_secs(1),
        }
    }

    #[test]
    fn target_selection_matches_dokodemo_and_port_map_semantics() {
        let normal = config(false, 80);
        let target = normal
            .udp_target(
                Some(Destination {
                    network: Network::Udp,
                    address: Address::Ipv4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
                    port: Port::new(53),
                }),
                Port::new(1000),
            )
            .unwrap();
        assert_eq!(target.0.port, Port::new(2000));
        assert_eq!(
            target.0.address,
            Address::Ipv4(std::net::Ipv4Addr::new(127, 0, 0, 2))
        );
        assert!(!target.1);

        let mut follow = config(true, 80);
        let original = Destination {
            network: Network::Udp,
            address: Address::Ipv4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
            port: Port::new(53),
        };
        let target = follow
            .udp_target(Some(original.clone()), Port::new(1000))
            .unwrap();
        assert_eq!(target.0, original);
        assert!(target.1);

        // followRedirect ignores portMap and falls back to rewriteAddress/port.
        let fallback = follow.udp_target(None, Port::new(1000)).unwrap();
        assert_eq!(
            fallback.0.address,
            Address::Ipv4(std::net::Ipv4Addr::LOCALHOST)
        );
        assert_eq!(fallback.0.port, Port::new(80));
        assert!(!fallback.1);

        follow.address = None;
        assert!(follow.udp_target(None, Port::new(1000)).is_none());
    }
}
