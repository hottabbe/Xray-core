//! Shared QUIC socket, TLS, flow control and endpoint lifetime. Only Hysteria
//! uses the DATAGRAM parameter adapter and negotiates the rate after auth.

mod congestion;
pub(crate) mod http3;
#[cfg(test)]
mod packet_tests;
mod parameters;
mod socket;

use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use quinn::{
    ClientConfig, Connection, Endpoint, EndpointConfig, ServerConfig, TokioRuntime,
    TransportConfig, VarInt,
    crypto::rustls::{HandshakeData, QuicClientConfig, QuicServerConfig},
};
use quinn_proto::{ConnectionIdGenerator, RandomConnectionIdGenerator};
use tokio::{
    sync::mpsc,
    task::{JoinHandle, JoinSet},
    time::{Instant, timeout, timeout_at},
};
use xrustcore_core::async_trait;
use xrustcore_net::{Address, Destination, Network};
use xrustcore_proto::xray::transport::internet::{QuicParams, tls::Config as TlsConfig};
use xrustcore_session::CancellationToken;

use crate::{
    DialContext, ListenContext, Listener, MemoryStreamConfig, StreamAddr, TransportError,
    TransportError::{InvalidConfig, UnsupportedSetting},
    finalmask::{BaseDialer, PacketIo, UdpChain},
    http_common::Accepted,
    raw, tls,
};
pub(crate) use congestion::Rate;

#[derive(Clone, Copy)]
pub(crate) enum Profile {
    Hysteria,
    Xhttp {
        keep_alive: Option<Duration>,
    },
    Masque {
        keep_alive: Option<Duration>,
        connection_id_len: Option<usize>,
    },
}

pub(crate) struct Setup {
    settings: Arc<Settings>,
    tls: TlsConfig,
    masks: UdpChain,
}

struct Settings {
    debug: congestion::DebugFlags,
    profile: Profile,
    params: QuicParams,
    stream_window: VarInt,
    max_stream_window: VarInt,
    initial_window: VarInt,
    window: VarInt,
}

fn window(n: u64, default: u64) -> Result<VarInt, TransportError> {
    match n {
        0 => VarInt::from_u64(default),
        16_384..=1_073_741_824 => VarInt::from_u64(n),
        _ => return Err(InvalidConfig("QUIC receive window outside 16 KiB..=1 GiB")),
    }
    .map_err(|_| InvalidConfig("invalid QUIC window"))
}

impl Settings {
    fn new(mut q: QuicParams, profile: Profile) -> Result<Self, TransportError> {
        congestion::validate(&q)?;
        if !matches!(q.max_idle_timeout, 0 | 4..=120)
            || !matches!(q.keep_alive_period, 0 | 2..=60)
            || !matches!(q.max_incoming_streams, 0 | 8..=65536)
        {
            return Err(InvalidConfig(
                "invalid QUIC timeout, keepalive or incoming stream limit",
            ));
        }
        let (stream, initial, max) = match profile {
            Profile::Hysteria => (8, 20, 20),
            Profile::Xhttp { .. } => {
                match q.congestion.as_str() {
                    "" => q.congestion = "bbr".into(),
                    "brutal" => {
                        return Err(InvalidConfig("XHTTP requires force-brutal, bbr or reno"));
                    }
                    _ => {}
                }
                (2, 3, 15)
            }
            Profile::Masque { .. } => {
                // MASQUE treats "brutal" as BBR; only "force-brutal" uses the
                // Brutal controller, matching transport/internet/masque.
                match q.congestion.as_str() {
                    "" | "brutal" => q.congestion = "bbr".into(),
                    _ => {}
                }
                (6, 3, 15)
            }
        };
        let hysteria = matches!(profile, Profile::Hysteria);
        let (stream_window, max_stream_window) = if hysteria {
            // Go sets the initial credits independently. A smaller tuning
            // ceiling prevents further growth, never reduces the initial grant.
            (
                window(q.init_stream_receive_window, stream << 20)?,
                window(q.max_stream_receive_window, stream << 20)?,
            )
        } else {
            if q.init_stream_receive_window != 0
                && q.max_stream_receive_window != 0
                && q.init_stream_receive_window != q.max_stream_receive_window
            {
                return Err(UnsupportedSetting("QUIC variable stream window"));
            }
            let fixed = window(
                q.init_stream_receive_window
                    .max(q.max_stream_receive_window),
                stream << 20,
            )?;
            (fixed, fixed)
        };
        let max = window(q.max_conn_receive_window, max << 20)?;
        let initial_window = window(
            q.init_conn_receive_window,
            if hysteria {
                initial << 20
            } else {
                max.into_inner().min(initial << 20)
            },
        )?;
        if !hysteria && q.max_conn_receive_window != 0 && initial_window > max {
            return Err(InvalidConfig(
                "QUIC initial connection window exceeds maximum",
            ));
        }
        Ok(Self {
            debug: congestion::DebugFlags::default(),
            profile,
            params: q,
            stream_window,
            max_stream_window,
            initial_window,
            window: max,
        })
    }

    fn for_stream(
        params: QuicParams,
        profile: Profile,
        memory: &MemoryStreamConfig,
    ) -> Result<Arc<Self>, TransportError> {
        let mut settings = Self::new(params, profile)?;
        settings.debug =
            congestion::DebugFlags::from_env(&memory.finalmask.resolved_platform_env());
        Ok(Arc::new(settings))
    }

    fn chrome(&self, server: bool) -> bool {
        !server
            && !self.params.disable_chrome_parrot
            && matches!(self.profile, Profile::Hysteria | Profile::Xhttp { .. })
    }

    fn stream_receive_window_for(&self, server: bool) -> VarInt {
        if self.chrome(server) {
            (6u32 << 20).into()
        } else {
            self.stream_window
        }
    }

    fn initial_receive_window(&self, server: bool) -> VarInt {
        if self.chrome(server) {
            (15u32 << 20).into()
        } else {
            self.initial_window
        }
    }

    fn max_receive_window(&self, server: bool) -> VarInt {
        self.window.max(self.initial_receive_window(server))
    }

    fn initial_mtu_for(&self, server: bool) -> u16 {
        match self.profile {
            Profile::Hysteria => {
                if self.chrome(server) {
                    1250
                } else {
                    1280
                }
            }
            Profile::Xhttp { .. } => {
                if self.chrome(server) {
                    1250
                } else {
                    1280
                }
            }
            Profile::Masque { .. } => 1350,
        }
    }

    fn max_udp_payload_size_for(&self, server: bool) -> Option<u16> {
        match self.profile {
            Profile::Hysteria => {
                if self.chrome(server) {
                    Some(1472)
                } else {
                    Some(1452)
                }
            }
            _ => None,
        }
    }

    fn idle(&self, server: bool) -> u32 {
        // apernet/quic-go's ChromeParrot pins the timeout even when the
        // XHTTP dialer supplied net.ConnIdleTimeout (300 seconds).
        if self.chrome(server) {
            30
        } else if self.params.max_idle_timeout != 0 {
            self.params.max_idle_timeout as u32
        } else if !server && matches!(self.profile, Profile::Xhttp { .. }) {
            300
        } else {
            30
        }
    }

    fn keep_alive(&self, server: bool) -> Option<Duration> {
        if server {
            return None;
        }
        let period = match (self.params.keep_alive_period, self.profile) {
            (0, Profile::Xhttp { keep_alive }) => keep_alive?,
            (0, Profile::Masque { keep_alive, .. }) => keep_alive?,
            (0, _) => return None,
            (n, _) => Duration::from_secs(n as u64),
        };
        let idle = u64::from(self.idle(server));
        let half_idle = if matches!(self.profile, Profile::Hysteria) {
            Duration::from_secs(idle) / 2
        } else {
            Duration::from_secs(idle / 2)
        };
        Some(period.min(half_idle))
    }

    fn transport(&self, server: bool, rate: &Arc<Rate>) -> Arc<TransportConfig> {
        let q = &self.params;
        if matches!(self.profile, Profile::Hysteria) {
            // Go leaves quic-go's default Reno controller installed until H3
            // auth succeeds, then swaps to the negotiated controller.
            rate.set_mode(congestion::Mode::Reno);
        } else {
            rate.negotiate(q, server, 0);
        }
        let mut t = TransportConfig::default();
        t.stream_receive_window(self.stream_receive_window_for(server))
            .receive_window(self.initial_receive_window(server))
            .max_idle_timeout(Some(VarInt::from_u32(self.idle(server) * 1000).into()))
            .keep_alive_interval(self.keep_alive(server))
            .enable_segmentation_offload(!q.disable_gso);
        match self.profile {
            Profile::Hysteria => {
                t.quic_go_packetization(self.chrome(server))
                    .initial_rtt(Duration::from_millis(100))
                    .receive_window_limits(
                        self.max_stream_window
                            .max(self.stream_receive_window_for(server)),
                        self.max_receive_window(server),
                    )
                    .initial_mtu(self.initial_mtu_for(server))
                    .datagram_receive_buffer_size(Some(256 * 1024))
                    .datagram_send_queue_limit(32)
                    .datagram_send_buffer_size(256 * 1024);
                if server {
                    let limit = if q.max_incoming_streams == 0 {
                        1024
                    } else {
                        q.max_incoming_streams as u32
                    };
                    t.max_concurrent_bidi_streams(limit.into());
                } else if self.chrome(server) {
                    t.max_concurrent_bidi_streams(100u32.into())
                        .max_concurrent_uni_streams(103u32.into());
                }
            }
            Profile::Xhttp { .. } => {
                // XHTTP carries only HTTP/3 streams. Match the effective
                // Chrome limits without enabling Hysteria's datagram mode.
                t.datagram_receive_buffer_size(None);
                if self.chrome(server) {
                    t.initial_mtu(1250)
                        .stream_receive_window((6u32 << 20).into())
                        .receive_window((15u32 << 20).into())
                        .max_concurrent_bidi_streams(100u32.into())
                        .max_concurrent_uni_streams(103u32.into());
                } else {
                    let limit = if server && q.max_incoming_streams == 0 {
                        100
                    } else {
                        q.max_incoming_streams as u32
                    };
                    t.initial_mtu(1280)
                        .max_concurrent_bidi_streams(limit.into());
                }
            }
            Profile::Masque { .. } => {
                t.initial_mtu(1350)
                    .datagram_receive_buffer_size(Some(256 * 1024))
                    .datagram_send_buffer_size(1024 * 1024);
                let limit = if server && q.max_incoming_streams > 0 {
                    q.max_incoming_streams as u32
                } else {
                    100
                };
                t.max_concurrent_bidi_streams(limit.into())
                    .max_concurrent_uni_streams(limit.into());
            }
        }
        if q.disable_path_mtu_discovery
            || !cfg!(any(
                target_os = "linux",
                target_os = "windows",
                target_os = "macos"
            ))
        {
            t.mtu_discovery_config(None);
        }
        congestion::configure(&mut t, matches!(self.profile, Profile::Hysteria), rate);
        Arc::new(t)
    }

    fn client_config(
        &self,
        mut tls: Arc<rustls::ClientConfig>,
        rate: &Arc<Rate>,
    ) -> Result<ClientConfig, TransportError> {
        let chrome = self.chrome(false);
        if chrome && matches!(self.profile, Profile::Hysteria) {
            // The shared TLS cache must never retain per-connection GREASE.
            tls::chrome_quic(Arc::make_mut(&mut tls))?;
        }
        let crypto = Arc::new(
            QuicClientConfig::try_from(tls)
                .map_err(|_| InvalidConfig("invalid QUIC client TLS"))?,
        );
        let mut config = ClientConfig::new(match self.profile {
            Profile::Hysteria => Arc::new(parameters::Client::new(crypto, chrome)),
            Profile::Xhttp { .. } | Profile::Masque { .. } => crypto,
        });
        if matches!(self.profile, Profile::Hysteria) {
            config.initial_dst_cid_provider(Arc::new(move || {
                let len = if chrome { 8 } else { fastrand::usize(8..=20) };
                RandomConnectionIdGenerator::new(len).generate_cid()
            }));
        }
        config.transport_config(self.transport(false, rate));
        Ok(config)
    }

    fn endpoint(&self, server: bool) -> Result<EndpointConfig, TransportError> {
        let mut endpoint = EndpointConfig::default();
        if let Some(size) = self.max_udp_payload_size_for(server) {
            endpoint
                .max_udp_payload_size(size)
                .map_err(|_| InvalidConfig("invalid QUIC max UDP payload size"))?;
        }
        if matches!(self.profile, Profile::Hysteria) {
            // Go's client never sets a reset key. On the server it is optional.
            endpoint
                .grease_quic_bit(false)
                .send_stateless_resets(server && !self.params.disable_stateless_reset);
        }
        let len = match (self.profile, server) {
            (
                Profile::Masque {
                    connection_id_len, ..
                },
                false,
            ) => connection_id_len,
            (Profile::Hysteria, _) | (Profile::Xhttp { .. }, false) => {
                // Dedicated client sockets permit an empty Chrome source CID.
                Some(if self.chrome(server) { 0 } else { 4 })
            }
            _ => None,
        };
        if let Some(len) = len {
            endpoint.cid_generator(move || Box::new(RandomConnectionIdGenerator::new(len)));
        }
        Ok(endpoint)
    }
}

pub(crate) fn udp(dest: &Destination) -> Result<Destination, TransportError> {
    if !matches!(dest.network, Network::Tcp | Network::Udp) {
        return Err(TransportError::UnsupportedNetwork(dest.network));
    }
    Ok(Destination::new(
        Network::Udp,
        dest.address.clone(),
        dest.port,
    )?)
}

pub(crate) struct Connected {
    pub conn: Connection,
    pub rate: Arc<Rate>,
    pub local: SocketAddr,
    pub sni: Option<String>,
    settings: Arc<Settings>,
}

impl Connected {
    fn new(
        conn: Connection,
        rate: Arc<Rate>,
        local: SocketAddr,
        settings: Arc<Settings>,
    ) -> Result<Self, TransportError> {
        let data = conn
            .handshake_data()
            .and_then(|d| d.downcast::<HandshakeData>().ok())
            .filter(|data| data.protocol.as_deref() == Some(b"h3"))
            .ok_or(InvalidConfig("QUIC did not negotiate h3"))?;
        let link = Self {
            conn,
            rate,
            local,
            sni: data.server_name,
            settings,
        };
        if matches!(
            link.settings.profile,
            Profile::Xhttp { .. } | Profile::Masque { .. }
        ) {
            link.expand_window();
        }
        Ok(link)
    }

    fn expand_window(&self) {
        let server = self.conn.side().is_server();
        let initial = self.settings.initial_receive_window(server);
        let target = self.settings.max_receive_window(server);
        if target > initial {
            self.conn.set_receive_window(target);
        }
    }

    pub(crate) fn brutal_down(&self) -> u64 {
        self.settings.params.brutal_down
    }

    pub(crate) fn authenticated(&self, remote_rx: u64) {
        self.rate.negotiate(
            &self.settings.params,
            self.conn.side().is_server(),
            remote_rx,
        );
    }
}

impl Setup {
    pub(crate) fn parse(
        memory: &MemoryStreamConfig,
        profile: Profile,
    ) -> Result<Self, TransportError> {
        raw::validate_security(memory)?;
        memory.finalmask.tcp_chain()?;
        let masks = memory.finalmask.udp_chain_for(1452)?;
        masks.validate_quic_masks(matches!(profile, Profile::Hysteria))?;
        let tls = tls::h3_settings(memory)?;
        let mut params = memory.quic_params.clone().unwrap_or_default();
        params.disable_gso |= !masks.is_empty();
        let settings = Settings::for_stream(params, profile, memory)?;
        Ok(Self {
            settings,
            tls,
            masks,
        })
    }

    pub(crate) fn parse_with_tls(
        memory: &MemoryStreamConfig,
        profile: Profile,
        tls: TlsConfig,
    ) -> Result<Self, TransportError> {
        raw::validate_security(memory)?;
        memory.finalmask.tcp_chain()?;
        let masks = memory.finalmask.udp_chain_for(1452)?;
        masks.validate_quic()?;
        let mut params = memory.quic_params.clone().unwrap_or_default();
        params.disable_gso |= !masks.is_empty();
        let settings = Settings::for_stream(params, profile, memory)?;
        Ok(Self {
            settings,
            tls,
            masks,
        })
    }

    pub(crate) async fn connect(self, ctx: &DialContext) -> Result<Connected, TransportError> {
        self.connect_with(ctx, |masks, dest| masks.dial(ctx, dest))
            .await
    }

    pub(crate) async fn connect_rustls(
        self,
        ctx: &DialContext,
        tls: Arc<rustls::ClientConfig>,
        name: String,
    ) -> Result<Connected, TransportError> {
        self.connect_with_tls(ctx, tls, name, |masks, dest| masks.dial(ctx, dest))
            .await
    }

    // A resolver uses the base socket dialer. Going through FinalMask::dial
    // here would let an XDNS resolver recursively start another resolver.
    pub(crate) async fn connect_resolver(
        self,
        ctx: &DialContext,
        options: &BaseDialer,
    ) -> Result<Connected, TransportError> {
        self.connect_with(ctx, |masks, dest| async move {
            if !masks.is_empty() {
                return Err(InvalidConfig("unexpected resolver masks"));
            }
            masks.dial_base(&dest, options.clone()).await
        })
        .await
    }

    async fn connect_with<Fut>(
        self,
        ctx: &DialContext,
        open: impl FnOnce(UdpChain, Destination) -> Fut,
    ) -> Result<Connected, TransportError>
    where
        Fut: Future<Output = Result<PacketIo, TransportError>>,
    {
        let (tls, name) = tls::Client::h3(ctx, &self.tls).await?;
        self.connect_with_tls(ctx, tls, name, open).await
    }

    async fn connect_with_tls<Fut>(
        self,
        ctx: &DialContext,
        tls: Arc<rustls::ClientConfig>,
        name: String,
        open: impl FnOnce(UdpChain, Destination) -> Fut,
    ) -> Result<Connected, TransportError>
    where
        Fut: Future<Output = Result<PacketIo, TransportError>>,
    {
        let dest = udp(&ctx.destination)?;
        let rate = Arc::new(Rate::new(self.settings.debug));
        let config = self.settings.client_config(tls, &rate)?;
        let endpoint_config = self.settings.endpoint(false)?;
        let socket = open(self.masks, dest).await?.into_quic()?;
        let peer = socket.peer_addr()?;
        let local = socket.local_addr()?;
        let endpoint = Endpoint::new_with_abstract_socket(
            endpoint_config,
            None,
            socket::wrap(socket)?,
            Arc::new(TokioRuntime),
        )?;
        let conn = endpoint
            .connect_with(config, peer, &name)
            .map_err(io::Error::other)?
            .await?;
        // Quinn's endpoint driver lives until its last connection drains.
        Connected::new(conn, rate, local, self.settings)
    }

    pub(crate) async fn bind(self, ctx: &ListenContext) -> Result<Bound, TransportError> {
        self.masks.validate_server()?;
        let options = raw::socket_options(ctx.stream_config.sockopt.as_ref(), true)?;
        let bind = udp(&ctx.bind)?;
        if matches!(bind.address, Address::Domain(_)) {
            return Err(InvalidConfig("QUIC bind requires an IP"));
        }
        let require = ctx.stream_config.tls.require_client_certificate;
        let tls = tokio::task::spawn_blocking(move || tls::h3_server(self.tls, require)).await??;
        let crypto = Arc::new(
            QuicServerConfig::try_from(tls)
                .map_err(|_| InvalidConfig("invalid QUIC server TLS"))?,
        );
        let mut config = ServerConfig::with_crypto(match self.settings.profile {
            Profile::Hysteria => Arc::new(parameters::Server::new(crypto)),
            Profile::Xhttp { .. } | Profile::Masque { .. } => crypto,
        });
        let hysteria = matches!(self.settings.profile, Profile::Hysteria);
        config
            .migration(hysteria)
            .direct_rebinding(hysteria)
            .max_incoming(64);
        let endpoint_config = self.settings.endpoint(true)?;
        let socket = self.masks.listen(&options, &bind).await?;
        let local = socket.local_addr()?;
        let socket = socket::Socket::new(socket::wrap(socket)?);
        let endpoint = Endpoint::new_with_abstract_socket(
            endpoint_config,
            Some(config.clone()),
            socket.clone(),
            Arc::new(TokioRuntime),
        )?;
        Ok(Bound {
            endpoint,
            config,
            socket,
            local,
            settings: self.settings,
            budget: ctx.handshake_timeout,
        })
    }
}

pub(crate) struct Bound {
    endpoint: Endpoint,
    config: ServerConfig,
    socket: Arc<socket::Socket>,
    local: SocketAddr,
    settings: Arc<Settings>,
    budget: Duration,
}

impl Bound {
    pub(crate) fn listen<F>(
        self,
        cancel: CancellationToken,
        incoming: mpsc::Receiver<Accepted>,
        serve: impl Fn(Connected, Instant) -> F + Send + Sync + 'static,
    ) -> Box<dyn Listener>
    where
        F: Future<Output = Result<(), TransportError>> + Send + 'static,
    {
        let addr = StreamAddr::Ip(self.local);
        let stop = cancel.clone();
        let serve = Arc::new(serve);
        let task = tokio::spawn(async move {
            let mut tasks = JoinSet::new();
            loop {
                let incoming = tokio::select! {
                    biased;
                    () = stop.cancelled() => break,
                    Some(_) = tasks.join_next(), if !tasks.is_empty() => continue,
                    next = self.endpoint.accept() => match next {Some(conn) => conn, None => break},
                };
                if tasks.len() >= 256 {
                    incoming.refuse();
                    continue;
                }
                let settings = self.settings.clone();
                let mut config = self.config.clone();
                let serve = serve.clone();
                let deadline = Instant::now() + self.budget;
                tasks.spawn(async move {
                    // Failures and timeouts are local to the offending peer.
                    let rate = Arc::new(Rate::new(settings.debug));
                    config.transport_config(settings.transport(true, &rate));
                    let connecting = incoming.accept_with(Arc::new(config))?;
                    let conn = timeout_at(deadline, connecting)
                        .await
                        .map_err(|_| TransportError::TimedOut(self.budget))??;
                    let link = Connected::new(conn, rate, self.local, settings)?;
                    serve(link, deadline).await
                });
            }
            tasks.shutdown().await;
            self.endpoint.close(0x100u32.into(), b"");
            let _ = timeout(Duration::from_millis(250), self.endpoint.wait_idle()).await;
            self.socket.close();
        });
        Box::new(QuicListener {
            addr,
            cancel,
            incoming,
            task,
        })
    }
}

struct QuicListener {
    addr: StreamAddr,
    cancel: CancellationToken,
    incoming: mpsc::Receiver<Accepted>,
    task: JoinHandle<()>,
}

impl Drop for QuicListener {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

#[async_trait]
impl Listener for QuicListener {
    fn local_addr(&self) -> &StreamAddr {
        &self.addr
    }

    async fn accept(&mut self) -> Accepted {
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => Err(TransportError::Cancelled),
            stream = self.incoming.recv() => stream.unwrap_or(Err(TransportError::Cancelled)),
        }
    }

    async fn close(mut self: Box<Self>) {
        self.cancel.cancel();
        let _ = (&mut self.task).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xhttp_idle_and_opt_in_client_keepalive() {
        let xhttp = |q, keep_alive| Settings::new(q, Profile::Xhttp { keep_alive }).unwrap();
        let defaults = xhttp(QuicParams::default(), None);
        assert_eq!(defaults.params.congestion, "bbr");
        for server in [false, true] {
            assert_eq!(defaults.idle(server), 30);
            assert_eq!(defaults.keep_alive(server), None);
        }
        let mut q = QuicParams {
            disable_chrome_parrot: true,
            ..Default::default()
        };
        let xmux = Some(Duration::from_secs(7));
        let fallback = xhttp(q.clone(), xmux);
        assert_eq!(fallback.idle(false), 300);
        assert_eq!(fallback.keep_alive(false), xmux);
        assert_eq!(fallback.idle(true), 30);
        assert_eq!(fallback.keep_alive(true), None);
        q.max_idle_timeout = 8;
        q.keep_alive_period = 6;
        let explicit = xhttp(q.clone(), xmux);
        assert_eq!(explicit.idle(false), 8);
        assert_eq!(explicit.keep_alive(false), Some(Duration::from_secs(4)));
        q.disable_chrome_parrot = false;
        let chrome = xhttp(q, xmux);
        assert_eq!(chrome.idle(false), 30);
        assert_eq!(chrome.keep_alive(false), Some(Duration::from_secs(6)));
        assert_eq!(chrome.idle(true), 8);
        assert_eq!(chrome.keep_alive(true), None);
    }

    #[test]
    fn hysteria_quic_params_go_mapping() {
        use congestion::{BbrProfile, Mode};

        let defaults = Settings::new(QuicParams::default(), Profile::Hysteria).unwrap();
        assert!(defaults.chrome(false));
        assert!(!defaults.chrome(true));
        assert_eq!(defaults.idle(false), 30);
        assert_eq!(defaults.idle(true), 30);
        assert_eq!(defaults.keep_alive(false), None);
        assert_eq!(defaults.keep_alive(true), None);
        assert_eq!(defaults.initial_mtu_for(false), 1250);
        assert_eq!(defaults.initial_mtu_for(true), 1280);
        assert_eq!(defaults.max_udp_payload_size_for(false), Some(1472));
        assert_eq!(defaults.max_udp_payload_size_for(true), Some(1452));
        // ChromeParrot client pins 6 MiB stream / 15 MiB initial conn while
        // the configured maximum stays 20 MiB.
        assert_eq!(
            defaults.stream_receive_window_for(false).into_inner(),
            6 << 20
        );
        assert_eq!(
            defaults.initial_receive_window(false).into_inner(),
            15 << 20
        );
        assert_eq!(defaults.max_receive_window(false).into_inner(), 20 << 20);
        // Server never parrots Chrome: Go Hysteria defaults 8 MiB / 20 MiB.
        assert_eq!(
            defaults.stream_receive_window_for(true).into_inner(),
            8 << 20
        );
        assert_eq!(defaults.initial_receive_window(true).into_inner(), 20 << 20);
        assert_eq!(defaults.max_receive_window(true).into_inner(), 20 << 20);

        let rate = Arc::new(Rate::default());
        defaults.transport(false, &rate);
        assert_eq!(rate.mode(), Mode::Reno);
        let xhttp =
            Settings::new(QuicParams::default(), Profile::Xhttp { keep_alive: None }).unwrap();
        let rate = Arc::new(Rate::default());
        xhttp.transport(false, &rate);
        assert_eq!(rate.mode(), Mode::Bbr(BbrProfile::Standard));

        // Without ChromeParrot Hysteria uses the Go non-Chrome values.
        let plain = Settings::new(
            QuicParams {
                disable_chrome_parrot: true,
                ..Default::default()
            },
            Profile::Hysteria,
        )
        .unwrap();
        assert!(!plain.chrome(false));
        assert_eq!(plain.initial_mtu_for(false), 1280);
        assert_eq!(plain.max_udp_payload_size_for(false), Some(1452));
        assert_eq!(plain.stream_receive_window_for(false).into_inner(), 8 << 20);
        assert_eq!(plain.initial_receive_window(false).into_inner(), 20 << 20);

        let low_caps = Settings::new(
            QuicParams {
                disable_chrome_parrot: true,
                max_stream_receive_window: 16384,
                init_conn_receive_window: 65536,
                max_conn_receive_window: 32768,
                ..Default::default()
            },
            Profile::Hysteria,
        )
        .unwrap();
        assert_eq!(
            low_caps.stream_receive_window_for(false).into_inner(),
            8 << 20
        );
        assert_eq!(low_caps.initial_receive_window(false).into_inner(), 65536);
        assert_eq!(low_caps.max_receive_window(false).into_inner(), 65536);

        // Explicit timeouts, windows, BBR profile and stateless-reset switch
        // are accepted; keepalive is capped at idle/2.
        let explicit = Settings::new(
            QuicParams {
                congestion: "bbr".into(),
                bbr_profile: "aggressive".into(),
                disable_chrome_parrot: true,
                max_idle_timeout: 9,
                keep_alive_period: 6,
                init_conn_receive_window: 16384,
                max_conn_receive_window: 32768,
                init_stream_receive_window: 16384,
                max_stream_receive_window: 16384,
                max_incoming_streams: 8,
                disable_stateless_reset: true,
                ..Default::default()
            },
            Profile::Hysteria,
        )
        .unwrap();
        assert_eq!(explicit.idle(false), 9);
        assert_eq!(
            explicit.keep_alive(false),
            Some(Duration::from_millis(4500))
        );
        assert_eq!(explicit.initial_receive_window(false).into_inner(), 16384);
        assert_eq!(explicit.max_receive_window(false).into_inner(), 32768);
        assert_eq!(
            explicit.stream_receive_window_for(false).into_inner(),
            16384
        );

        // ChromeParrot pins the starting windows even when smaller explicit
        // values were supplied (Go populateConfig behavior).
        let chrome_explicit = Settings::new(
            QuicParams {
                disable_chrome_parrot: false,
                max_idle_timeout: 8,
                init_conn_receive_window: 16384,
                max_conn_receive_window: 16384,
                init_stream_receive_window: 16384,
                max_stream_receive_window: 16384,
                ..Default::default()
            },
            Profile::Hysteria,
        )
        .unwrap();
        assert_eq!(chrome_explicit.idle(false), 30);
        assert_eq!(
            chrome_explicit.initial_receive_window(false).into_inner(),
            15 << 20
        );
        assert_eq!(
            chrome_explicit.max_receive_window(false).into_inner(),
            15 << 20
        );
        assert_eq!(
            chrome_explicit
                .stream_receive_window_for(false)
                .into_inner(),
            6 << 20
        );
    }
}
