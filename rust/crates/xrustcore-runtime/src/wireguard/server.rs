use std::sync::{Mutex, RwLock};

use xrustcore_api::tonic::Status;
use xrustcore_proto::xray::common::protocol::User;
use xrustcore_wireguard::{Error, PeerConfig, UserInfo};

use super::*;

type Users = Vec<(PublicKey, User)>;
type PeerPacket = (PublicKey, CancellationToken, Vec<u8>);

pub(crate) struct Server {
    prepared: Mutex<Option<(Prepared, mpsc::Receiver<Edit>)>>,
    edits: mpsc::Sender<Edit>,
    users: RwLock<Users>,
}

struct Edit {
    change: Change,
    done: oneshot::Sender<Result<(), Status>>,
}

enum Change {
    Add(User),
    Remove(String),
}

impl Server {
    pub(crate) fn new(raw: proto::DeviceConfig) -> SettingsResult<Self> {
        let users = raw
            .users
            .iter()
            .map(|user| Ok((PeerConfig::try_from(user.clone())?.public_key, user.clone())))
            .collect::<Result<_, Error>>()?;
        let prepared = Prepared::new(raw, false)?;
        let (edits, receive) = mpsc::channel(QUEUE);
        Ok(Self {
            prepared: Mutex::new(Some((prepared, receive))),
            edits,
            users: RwLock::new(users),
        })
    }

    pub(crate) fn users(&self, email: &str) -> Vec<User> {
        self.users
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(_, user)| email.is_empty() || user.email == email)
            .map(|(_, user)| user.clone())
            .collect()
    }

    pub(crate) fn count(&self) -> i64 {
        self.users.read().unwrap_or_else(|e| e.into_inner()).len() as i64
    }

    pub(crate) async fn add_user(&self, user: User) -> Result<(), Status> {
        self.edit(Change::Add(user)).await
    }

    pub(crate) async fn remove_user(&self, email: String) -> Result<(), Status> {
        if email.is_empty() {
            return Err(Status::invalid_argument("Email must not be empty."));
        }
        self.edit(Change::Remove(email)).await
    }

    async fn edit(&self, change: Change) -> Result<(), Status> {
        let closed = || Status::failed_precondition("WireGuard inbound is closed");
        let (done, reply) = oneshot::channel();
        self.edits
            .send(Edit { change, done })
            .await
            .map_err(|_| closed())?;
        reply.await.map_err(|_| closed())?
    }

    fn apply(
        &self,
        device: &mut WireGuardDevice,
        change: Change,
    ) -> Result<Option<PublicKey>, Status> {
        let mut users = self.users.write().unwrap_or_else(|e| e.into_inner());
        match change {
            Change::Add(user) => {
                if !user.email.is_empty()
                    && users.iter().any(|(_, other)| user.email == other.email)
                {
                    return Err(Status::already_exists("duplicate WireGuard user email"));
                }
                let peer = PeerConfig::try_from(user.clone()).map_err(peer_status)?;
                let key = peer.public_key;
                device.add_peer(peer).map_err(peer_status)?;
                users.push((key, user));
                Ok(None)
            }
            Change::Remove(email) => {
                // Go treats removal of a nonexistent WireGuard user as success.
                let Some(index) = users.iter().position(|(_, user)| user.email == email) else {
                    return Ok(None);
                };
                let key = users[index].0;
                device.remove_peer(key);
                users.remove(index);
                Ok(Some(key))
            }
        }
    }

    pub(crate) async fn serve(
        &self,
        socket: PacketIo,
        inbound: Arc<InboundConfig>,
        dispatcher: Arc<Dispatcher>,
        logger: Arc<RuntimeLogger>,
        cancel: CancellationToken,
    ) -> ComponentResult {
        let (
            Prepared {
                stack, mut device, ..
            },
            mut edits,
        ) = self
            .prepared
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .ok_or("WireGuard inbound already started")?;
        let mut sockets = Sockets::new(
            [(Carrier::Listener, Socket::Masked(Box::new(socket)))],
            inbound.traffic.clone(),
        );
        let flows = InboundFlows {
            inbound,
            dispatcher,
            logger,
            cancel,
        };
        let (send_packet, mut packets) = mpsc::channel::<PeerPacket>(QUEUE);
        let mut links = HashMap::<PublicKey, PeerLink>::new();
        let origin = Instant::now();
        let result = async {
            loop {
                let deadline = poll_packets(&mut device, &sockets, origin)?;
                tokio::select! {
                    () = flows.cancel.cancelled() => return Ok(()),
                    () = device_timer(deadline, origin) => {}
                    Some(edit) = edits.recv() => {
                        let updated = self.apply(&mut device, edit.change);
                        if let Ok(Some(key)) = updated
                            && let Some(mut link) = links.remove(&key)
                        {
                            link.close().await;
                        }
                        let _ = edit.done.send(updated.map(|_| ()));
                    }
                    Some((key, generation, packet)) = packets.recv() => {
                        if !generation.is_cancelled()
                            && let Ok(Some(out)) = device.encapsulate_for_peer(key, &packet, Time::now(origin)?)
                        {
                            sockets.send(out);
                        }
                    }
                    Some((source, packet)) = sockets.receive.recv() => {
                        device.set_under_load(sockets.receive.len() >= QUEUE / 2);
                        match device.handle_udp_packet(source, &packet, Time::now(origin)?) {
                            Ok(Event::Transmit(reply)) => sockets.send(reply),
                            Ok(Event::Deliver { peer, packet }) => {
                                let link = match links.entry(peer) {
                                    Entry::Occupied(link) => link.into_mut(),
                                    Entry::Vacant(slot) => {
                                        let Some(user) = device.peer_config(peer).and_then(|p| p.user.as_ref()) else {
                                            continue;
                                        };
                                        slot.insert(PeerLink::start(peer, user, stack.clone(), &flows, send_packet.clone())?)
                                    }
                                };
                                let _ = link.tun.try_inject(packet);
                            }
                            _ => {}
                        }
                    }
                    Some(result) = sockets.tasks.join_next() => {
                        result?;
                        return Err(io::Error::new(io::ErrorKind::NotConnected, "WireGuard inbound UDP socket closed").into());
                    }
                }
            }
        }.await;
        drop(edits);
        sockets.tasks.shutdown().await;
        for link in links.values() {
            link.cancel.cancel();
        }
        for link in links.values_mut() {
            link.close().await;
        }
        result
    }
}

fn peer_status(error: Error) -> Status {
    if error == Error::DuplicatePeer {
        Status::already_exists(error.to_string())
    } else {
        Status::invalid_argument(error.to_string())
    }
}

// Scope stack queues and flow lifetimes to one authenticated peer generation.
// In particular, queued IP or fragments cannot cross a remove/re-add boundary.
struct PeerLink {
    tun: MemoryTun,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

impl PeerLink {
    fn start(
        key: PublicKey,
        user: &UserInfo,
        mut config: Config,
        flows: &InboundFlows,
        packets: mpsc::Sender<PeerPacket>,
    ) -> Result<Self, xrustcore_tun::Error> {
        config.udp_idle_timeout =
            connection_idle(flows.dispatcher.user_stats.policy.as_ref(), user.level)
                .max(Duration::from_secs(1));
        let tun = MemoryTun::new(QUEUE);
        let stack = Stack::start(config, tun.clone())?;
        let cancel = flows.cancel.child_token();
        let mut flows = flows.clone();
        flows.cancel = cancel.clone();
        let user = UserInfo {
            email: user.email.clone(),
            level: user.level,
        };
        let task = tokio::spawn({
            let tun = tun.clone();
            async move {
                let output = async {
                    while let Ok(packet) = tun.recv_outbound().await {
                        if packets
                            .send((key, flows.cancel.clone(), packet))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                };
                let proxy = async {
                    let _ = flows.serve(&stack, &user).await;
                    flows.cancel.cancel();
                };
                tokio::join!(proxy, async {
                    tokio::select! {
                        () = flows.cancel.cancelled() => {}
                        () = output => flows.cancel.cancel(),
                    }
                });
                stack.close().await;
            }
        });
        Ok(Self { tun, cancel, task })
    }

    async fn close(&mut self) {
        self.cancel.cancel();
        let _ = (&mut self.task).await;
    }
}

impl Drop for PeerLink {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}
