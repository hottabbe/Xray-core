use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::{sleep, timeout},
};
use xrustcore_mux::{
    CancellationToken, FrameMetadata, FrameOption, SessionStatus, encode_frame, encode_metadata,
};
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proxy::{
    BoxStream, Connector, ConnectorDispatcher, ControlState, DirectConnector, FrameEndpoints,
    IntranetWorker, ProxyError, PublicConfig, PublicPortal, ReverseError, ReverseRequest,
    encode_control, random_control,
    vless::{
        Addons, IntranetConfig, IntranetDispatcher, RequestCommand, RequestHeader, Uuid,
        VLESS_VERSION, VlessClientConfig, VlessServerConfig, VlessUser, encode_request_header,
        handle_vless,
    },
};
const WAIT: Duration = Duration::from_secs(5);
const USER_UUID: &str = "7ac4c931-134f-4380-930d-e3b003600b29";

fn user_id() -> Uuid {
    Uuid::parse(USER_UUID).unwrap()
}

fn tcp_dest(addr: SocketAddr) -> Destination {
    Destination::new(
        Network::Tcp,
        Address::from(addr.ip()),
        Port::new(addr.port()),
    )
    .unwrap()
}

async fn wait_for(mut predicate: impl FnMut() -> bool) {
    timeout(WAIT, async {
        loop {
            if predicate() {
                return;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

struct TaskGuard(JoinHandle<()>);

impl TaskGuard {
    fn spawn(future: impl std::future::Future<Output = ()> + Send + 'static) -> Self {
        Self(tokio::spawn(future))
    }
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct PublicServer {
    addr: SocketAddr,
    portal: Arc<PublicPortal>,
    _listener: TaskGuard,
}

impl PublicServer {
    async fn start(portal_config: PublicConfig) -> Self {
        let portal = Arc::new(PublicPortal::new(portal_config));
        let user = VlessUser::new(user_id()).with_reverse_tag("portal");
        let config = VlessServerConfig::new([user]).with_reverse_portal(Arc::clone(&portal));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = TaskGuard::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let connector = Arc::new(DirectConnector::default());
                let config = config.clone();
                tokio::spawn(async move {
                    let _ = handle_vless(stream, connector, &config).await;
                });
            }
        });
        Self {
            addr,
            portal,
            _listener: task,
        }
    }
}

fn intranet_worker(
    public_addr: SocketAddr,
    dispatcher: Arc<dyn IntranetDispatcher>,
) -> (IntranetWorker, IntranetConfig) {
    let server = tcp_dest(public_addr);
    let client = VlessClientConfig::new(user_id()).with_timeout(WAIT);
    let mut config = IntranetConfig::new("bridge", server, client);
    config.worker_interval = Duration::from_millis(20);
    config.carrier_idle_timeout = Duration::from_millis(500);
    config.dispatch_timeout = Some(WAIT);
    let worker = IntranetWorker::from_dyn(
        Arc::new(DirectConnector::default()),
        dispatcher,
        config.clone(),
    );
    (worker, config)
}

async fn start_echo_target() -> (SocketAddr, TaskGuard) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = TaskGuard::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 8192];
                loop {
                    match stream.read(&mut buffer).await {
                        Ok(0) => {
                            let _ = stream.shutdown().await;
                            break;
                        }
                        Ok(read) => {
                            if stream.write_all(&buffer[..read]).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            });
        }
    });
    (addr, task)
}

struct UserIngress {
    addr: SocketAddr,
    portal: Arc<PublicPortal>,
    _task: TaskGuard,
}

impl UserIngress {
    async fn start(
        portal: Arc<PublicPortal>,
        target: Destination,
        endpoints: Option<FrameEndpoints>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let loop_portal = Arc::clone(&portal);
        let task = TaskGuard::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let portal = Arc::clone(&loop_portal);
                let target = target.clone();
                let endpoints = endpoints.clone();
                tokio::spawn(async move {
                    let _ = portal.dispatch(target, stream, endpoints).await;
                });
            }
        });
        Self {
            addr,
            portal,
            _task: task,
        }
    }
}

#[tokio::test]
async fn intranet_public_tunnel_echo_and_shutdown() {
    let public = PublicServer::start(PublicConfig {
        heartbeat_interval: Duration::from_millis(50),
        heartbeat_active_every: 2,
        carrier_idle_timeout: Duration::from_millis(500),
        ..PublicConfig::new("portal")
    })
    .await;
    let dispatcher = Arc::new(ConnectorDispatcher::new(
        Arc::new(DirectConnector::default()),
        "bridge",
    ));
    let (worker, _config) = intranet_worker(public.addr, dispatcher);
    let handle = worker.spawn();
    wait_for(|| public.portal.worker_count() == 1 && handle.active_workers() == 1).await;

    let (echo_addr, _echo) = start_echo_target().await;
    let target = tcp_dest(echo_addr);
    let ingress = UserIngress::start(Arc::clone(&public.portal), target, None).await;

    let mut client = TcpStream::connect(ingress.addr).await.unwrap();
    client.write_all(b"hello reverse").await.unwrap();
    let mut reply = [0u8; 13];
    timeout(WAIT, client.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"hello reverse");
    drop(client);
    let _ = ingress.portal.total_sessions();

    timeout(WAIT, handle.shutdown()).await.unwrap().unwrap();
    wait_for(|| public.portal.worker_count() == 0).await;
}

fn tcp_endpoint(addr: SocketAddr) -> Destination {
    tcp_dest(addr)
}

fn rvs_header() -> Vec<u8> {
    let header = RequestHeader {
        version: VLESS_VERSION,
        uuid: user_id(),
        addons: Addons::default(),
        command: RequestCommand::Rvs,
        destination: Destination {
            network: Network::Tcp,
            address: Address::Domain("v1.rvs.cool".into()),
            port: Port::default(),
        },
    };
    let mut wire = Vec::new();
    encode_request_header(&header, &mut wire).unwrap();
    wire
}

async fn raw_rvs_client(addr: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(&rvs_header()).await.unwrap();
    let mut response = [0u8; 2];
    timeout(WAIT, stream.read_exact(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response, [0, 0]);
    stream
}

struct BreakableProxy {
    addr: SocketAddr,
    token: Arc<Mutex<CancellationToken>>,
    _task: TaskGuard,
}

impl BreakableProxy {
    async fn start(upstream: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let token = Arc::new(Mutex::new(CancellationToken::new()));
        let token_loop = Arc::clone(&token);
        let task = TaskGuard::spawn(async move {
            loop {
                let Ok((mut inbound, _)) = listener.accept().await else {
                    break;
                };
                let token_now = token_loop.lock().unwrap().clone();
                tokio::spawn(async move {
                    let Ok(mut outbound) = TcpStream::connect(upstream).await else {
                        return;
                    };
                    tokio::select! {
                        _ = token_now.cancelled() => {}
                        _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound) => {}
                    }
                });
            }
        });
        Self {
            addr,
            token,
            _task: task,
        }
    }

    fn break_connections(&self) {
        let mut guard = self.token.lock().unwrap();
        let old = std::mem::replace(&mut *guard, CancellationToken::new());
        old.cancel();
    }
}

async fn start_http_target() -> (SocketAddr, TaskGuard) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = TaskGuard::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut buffer = [0u8; 512];
                loop {
                    match stream.read(&mut buffer).await {
                        Ok(0) => return,
                        Ok(read) => {
                            request.extend_from_slice(&buffer[..read]);
                            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                                break;
                            }
                        }
                        Err(_) => return,
                    }
                }
                let body = if request.starts_with(b"GET /hello ") {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
                        .as_slice()
                } else {
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnope"
                        .as_slice()
                };
                let _ = stream.write_all(body).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (addr, task)
}

async fn echo_roundtrip(addr: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut client = TcpStream::connect(addr).await.unwrap();
    client.write_all(payload).await.unwrap();
    let mut reply = vec![0u8; payload.len()];
    timeout(WAIT, client.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    reply
}

async fn start_stack(
    portal_extra: impl FnOnce(&mut PublicConfig),
    intranet_extra: impl FnOnce(&mut IntranetConfig),
    dispatcher: Option<Arc<dyn IntranetDispatcher>>,
) -> (
    PublicServer,
    xrustcore_proxy::IntranetHandle,
    SocketAddr,
    TaskGuard,
) {
    let mut portal_config = PublicConfig {
        heartbeat_interval: Duration::from_millis(20),
        heartbeat_active_every: 2,
        carrier_idle_timeout: Duration::from_millis(500),
        ..PublicConfig::new("portal")
    };
    portal_extra(&mut portal_config);
    let public = PublicServer::start(portal_config).await;
    let dispatcher = dispatcher.unwrap_or_else(|| {
        Arc::new(ConnectorDispatcher::new(
            Arc::new(DirectConnector::default()),
            "bridge",
        ))
    });
    let server = tcp_dest(public.addr);
    let client = VlessClientConfig::new(user_id()).with_timeout(WAIT);
    let mut config = IntranetConfig::new("bridge", server, client);
    config.worker_interval = Duration::from_millis(20);
    config.carrier_idle_timeout = Duration::from_millis(500);
    config.dispatch_timeout = Some(WAIT);
    intranet_extra(&mut config);
    let worker = IntranetWorker::from_dyn(Arc::new(DirectConnector::default()), dispatcher, config);
    let handle = worker.spawn();
    wait_for(|| public.portal.worker_count() == 1).await;
    let (echo_addr, echo) = start_echo_target().await;
    (public, handle, echo_addr, echo)
}

#[tokio::test]
async fn concurrent_user_sessions_large_go_scenario() {
    let (public, handle, echo_addr, _echo) = start_stack(|_| {}, |_| {}, None).await;
    let target = tcp_dest(echo_addr);
    let ingress = UserIngress::start(Arc::clone(&public.portal), target, None).await;
    let addr = ingress.addr;

    let mut tasks = Vec::new();
    for session in 0..4u8 {
        tasks.push(tokio::spawn(async move {
            let mut client = TcpStream::connect(addr).await.unwrap();
            for round in 0..64u16 {
                let byte = session.wrapping_mul(31).wrapping_add(round as u8);
                let payload = vec![byte; 1024];
                client.write_all(&payload).await.unwrap();
                let mut reply = vec![0u8; payload.len()];
                timeout(WAIT, client.read_exact(&mut reply))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(reply, payload);
            }
        }));
    }
    for task in tasks {
        timeout(WAIT, task).await.unwrap().unwrap();
    }

    // 128 KiB in flight through bounded mux queues with concurrent reads.
    let client = TcpStream::connect(addr).await.unwrap();
    let data: Vec<u8> = (0..(128 * 1024)).map(|index| (index % 251) as u8).collect();
    let expected = data.clone();
    let (mut reader, mut writer) = client.into_split();
    let reader_task = tokio::spawn(async move {
        let mut reply = vec![0u8; expected.len()];
        timeout(WAIT, reader.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, expected);
    });
    timeout(WAIT, writer.write_all(&data))
        .await
        .unwrap()
        .unwrap();
    timeout(WAIT, reader_task).await.unwrap().unwrap();
    drop(writer);

    timeout(WAIT, handle.shutdown()).await.unwrap().unwrap();
    wait_for(|| public.portal.worker_count() == 0).await;
}

#[tokio::test]
async fn http_target_through_reverse_tunnel() {
    let (public, handle, http_addr, _http) = {
        let (public, handle, _, _) = start_stack(|_| {}, |_| {}, None).await;
        let (http_addr, http) = start_http_target().await;
        (public, handle, http_addr, http)
    };
    let ingress = UserIngress::start(Arc::clone(&public.portal), tcp_dest(http_addr), None).await;
    let mut client = TcpStream::connect(ingress.addr).await.unwrap();
    client
        .write_all(b"GET /hello HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    timeout(WAIT, client.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8(response).unwrap();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(text.ends_with("\r\n\r\nhello"));

    timeout(WAIT, handle.shutdown()).await.unwrap().unwrap();
    wait_for(|| public.portal.worker_count() == 0).await;
}

#[tokio::test]
async fn multiple_workers_scale_and_keep_existing_sessions() {
    let (public, handle, echo_addr, _echo) =
        start_stack(|_| {}, |config| config.max_connections_per_worker = 2, None).await;
    let ingress = UserIngress::start(Arc::clone(&public.portal), tcp_dest(echo_addr), None).await;

    let mut first = TcpStream::connect(ingress.addr).await.unwrap();
    let mut second = TcpStream::connect(ingress.addr).await.unwrap();
    for stream in [&mut first, &mut second] {
        stream.write_all(b"one").await.unwrap();
        let mut reply = [0u8; 3];
        timeout(WAIT, stream.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply, b"one");
    }

    wait_for(|| public.portal.worker_count() >= 2).await;
    let stats = public.portal.stats();
    assert!(stats.accepted_workers >= 2);
    assert!(stats.active_sessions >= 4);

    for stream in [&mut first, &mut second] {
        stream.write_all(b"still").await.unwrap();
        let mut reply = [0u8; 5];
        timeout(WAIT, stream.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply, b"still");
    }
    assert_eq!(echo_roundtrip(ingress.addr, b"third").await, b"third");

    drop(first);
    drop(second);
    timeout(WAIT, handle.shutdown()).await.unwrap().unwrap();
    wait_for(|| public.portal.worker_count() == 0).await;
}

#[tokio::test]
async fn reconnect_after_physical_link_break() {
    let public = PublicServer::start(PublicConfig {
        heartbeat_interval: Duration::from_millis(20),
        carrier_idle_timeout: Duration::from_millis(200),
        ..PublicConfig::new("portal")
    })
    .await;
    let proxy = BreakableProxy::start(public.addr).await;
    let server = tcp_dest(proxy.addr);
    let client = VlessClientConfig::new(user_id()).with_timeout(WAIT);
    let mut config = IntranetConfig::new("bridge", server, client);
    config.worker_interval = Duration::from_millis(20);
    config.carrier_idle_timeout = Duration::from_millis(200);
    let dispatcher = Arc::new(ConnectorDispatcher::new(
        Arc::new(DirectConnector::default()),
        "bridge",
    ));
    let handle =
        IntranetWorker::from_dyn(Arc::new(DirectConnector::default()), dispatcher, config).spawn();
    wait_for(|| public.portal.worker_count() == 1).await;

    let (echo_addr, _echo) = start_echo_target().await;
    let ingress = UserIngress::start(Arc::clone(&public.portal), tcp_dest(echo_addr), None).await;
    assert_eq!(echo_roundtrip(ingress.addr, b"before").await, b"before");

    proxy.break_connections();
    wait_for(|| {
        let stats = public.portal.stats();
        handle.connect_attempts() >= 2
            && handle.connect_successes() >= 2
            && stats.accepted_workers >= 2
            && stats.workers == 1
    })
    .await;
    assert_eq!(echo_roundtrip(ingress.addr, b"after").await, b"after");

    timeout(WAIT, handle.shutdown()).await.unwrap().unwrap();
    wait_for(|| public.portal.worker_count() == 0).await;
}

#[tokio::test]
async fn heartbeat_refreshes_worker_inactivity_and_drain_replaces_worker() {
    // Heartbeat keeps a low inactivity timeout alive.
    let public = PublicServer::start(PublicConfig {
        heartbeat_interval: Duration::from_millis(15),
        heartbeat_active_every: 1,
        worker_inactivity_timeout: Duration::from_millis(150),
        carrier_idle_timeout: Duration::from_millis(500),
        ..PublicConfig::new("portal")
    })
    .await;
    let client = VlessClientConfig::new(user_id()).with_timeout(WAIT);
    let mut config = IntranetConfig::new("bridge", tcp_dest(public.addr), client);
    config.worker_interval = Duration::from_millis(20);
    config.carrier_idle_timeout = Duration::from_millis(500);
    let dispatcher = Arc::new(ConnectorDispatcher::new(
        Arc::new(DirectConnector::default()),
        "bridge",
    ));
    let handle =
        IntranetWorker::from_dyn(Arc::new(DirectConnector::default()), dispatcher, config).spawn();
    wait_for(|| public.portal.worker_count() == 1).await;
    sleep(Duration::from_millis(320)).await;
    let stats = public.portal.stats();
    assert_eq!(stats.workers, 1);
    assert_eq!(stats.accepted_workers, 1);
    timeout(WAIT, handle.shutdown()).await.unwrap().unwrap();
    wait_for(|| public.portal.worker_count() == 0).await;

    // DRAIN after exceeding the connection threshold moves traffic to a new
    // worker and lets the old carrier close after its sessions go idle.
    let (public, handle, echo_addr, _echo) =
        start_stack(|config| config.drain_threshold = 1, |_| {}, None).await;
    let ingress = UserIngress::start(Arc::clone(&public.portal), tcp_dest(echo_addr), None).await;
    let mut old_session = TcpStream::connect(ingress.addr).await.unwrap();
    old_session.write_all(b"old1").await.unwrap();
    let mut reply = [0u8; 4];
    timeout(WAIT, old_session.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"old1");

    wait_for(|| {
        let stats = public.portal.stats();
        stats.accepted_workers >= 2 && stats.draining_workers >= 1
    })
    .await;
    // Existing session survives on the draining worker.
    old_session.write_all(b"old2").await.unwrap();
    timeout(WAIT, old_session.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"old2");
    assert_eq!(echo_roundtrip(ingress.addr, b"newr").await, b"newr");

    drop(old_session);
    wait_for(|| {
        let stats = public.portal.stats();
        stats.workers == 1 && stats.draining_workers == 0
    })
    .await;
    assert_eq!(echo_roundtrip(ingress.addr, b"post").await, b"post");

    timeout(WAIT, handle.shutdown()).await.unwrap().unwrap();
    wait_for(|| public.portal.worker_count() == 0).await;
}

#[tokio::test]
async fn endpoints_and_tag_are_propagated_to_dispatcher() {
    struct RecordingDispatcher {
        inner: Arc<DirectConnector>,
        seen: Mutex<Vec<ReverseRequest>>,
    }

    #[async_trait]
    impl IntranetDispatcher for RecordingDispatcher {
        async fn dispatch(&self, request: ReverseRequest) -> Result<BoxStream, ProxyError> {
            self.seen.lock().unwrap().push(request.clone());
            self.inner.connect(request.target).await
        }
    }

    let dispatcher = Arc::new(RecordingDispatcher {
        inner: Arc::new(DirectConnector::default()),
        seen: Mutex::new(Vec::new()),
    });
    let (public, handle, echo_addr, _echo) = start_stack(
        |_| {},
        |_| {},
        Some(dispatcher.clone() as Arc<dyn IntranetDispatcher>),
    )
    .await;
    let source = tcp_endpoint(SocketAddr::from(([127, 0, 0, 1], 41234)));
    let local = tcp_endpoint(SocketAddr::from(([127, 0, 0, 1], 443)));
    let endpoints = FrameEndpoints {
        source: Some(source.clone()),
        local: Some(local.clone()),
    };
    let ingress = UserIngress::start(
        Arc::clone(&public.portal),
        tcp_dest(echo_addr),
        Some(endpoints.clone()),
    )
    .await;
    assert_eq!(echo_roundtrip(ingress.addr, b"meta").await, b"meta");

    wait_for(|| !dispatcher.seen.lock().unwrap().is_empty()).await;
    let seen = dispatcher.seen.lock().unwrap().first().cloned().unwrap();
    assert_eq!(seen.tag, "bridge");
    assert_eq!(seen.target, tcp_dest(echo_addr));
    assert_eq!(seen.endpoints, Some(endpoints));

    timeout(WAIT, handle.shutdown()).await.unwrap().unwrap();
    wait_for(|| public.portal.worker_count() == 0).await;
}

#[tokio::test]
async fn cancellation_and_portal_shutdown_close_sessions() {
    let (public, handle, echo_addr, _echo) = start_stack(|_| {}, |_| {}, None).await;
    let target = tcp_dest(echo_addr);

    // Cancellation of one public dispatch ends only that session.
    let (mut client, server) = tokio::io::duplex(16 * 1024);
    let cancel = CancellationToken::new();
    let portal = Arc::clone(&public.portal);
    let target_clone = target.clone();
    let cancel_clone = cancel.clone();
    let dispatch = tokio::spawn(async move {
        portal
            .dispatch_with_cancel(target_clone, server, None, Some(cancel_clone))
            .await
    });
    client.write_all(b"cancel-me").await.unwrap();
    let mut reply = [0u8; 9];
    timeout(WAIT, client.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"cancel-me");
    cancel.cancel();
    timeout(WAIT, dispatch).await.unwrap().unwrap().unwrap();
    wait_for(|| public.portal.stats().active_sessions == 1).await;

    let ingress = UserIngress::start(Arc::clone(&public.portal), target.clone(), None).await;
    let mut active = TcpStream::connect(ingress.addr).await.unwrap();
    active.write_all(b"live").await.unwrap();
    let mut reply = [0u8; 4];
    timeout(WAIT, active.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"live");

    timeout(WAIT, handle.shutdown()).await.unwrap().unwrap();
    wait_for(|| public.portal.worker_count() == 0).await;
    let mut buffer = [0u8; 64];
    let read = timeout(WAIT, active.read(&mut buffer))
        .await
        .unwrap()
        .unwrap_or(0);
    assert_eq!(read, 0);
    let error = public
        .portal
        .dispatch(target.clone(), tokio::io::duplex(64).1, None)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        ProxyError::Reverse(ReverseError::NoWorkers(tag)) if tag == "portal"
    ));

    public.portal.close();
    let error = public
        .portal
        .dispatch(target.clone(), tokio::io::duplex(64).1, None)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        ProxyError::Reverse(ReverseError::Rejected(_))
    ));
    let error = public
        .portal
        .accept_rvs(tokio::io::duplex(64).0)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        ProxyError::Reverse(ReverseError::Rejected(_))
    ));
}

#[tokio::test]
async fn raw_public_rejects_malformed_frames_without_panics() {
    let cases: Vec<(&str, Vec<u8>, bool)> = vec![
        ("metadata too large", vec![0x02, 0x01], false),
        ("truncated metadata", vec![0x00, 0x0a, 0x00, 0x01], true),
        (
            "unknown status",
            vec![0x00, 0x04, 0x00, 0x01, 0x09, 0x00],
            false,
        ),
    ];
    for (name, bytes, shutdown) in cases {
        let public = PublicServer::start(PublicConfig::new("portal")).await;
        let mut stream = raw_rvs_client(public.addr).await;
        wait_for(|| public.portal.worker_count() == 1).await;
        stream.write_all(&bytes).await.unwrap();
        if shutdown {
            stream.shutdown().await.unwrap();
        }
        wait_for(|| public.portal.worker_count() == 0).await;
        let mut sink = [0u8; 256];
        let _ = timeout(Duration::from_millis(200), stream.read(&mut sink)).await;
        assert_eq!(
            public.portal.worker_count(),
            0,
            "malformed case {name} left a worker registered"
        );
    }

    // Oversized payload length is rejected before allocation.
    let public = PublicServer::start(PublicConfig::new("portal")).await;
    let mut stream = raw_rvs_client(public.addr).await;
    wait_for(|| public.portal.worker_count() == 1).await;
    let metadata = FrameMetadata {
        session_id: 1,
        status: SessionStatus::New,
        option: FrameOption::DATA,
        target: Some(tcp_dest(SocketAddr::from(([127, 0, 0, 1], 80)))),
        global_id: None,
        endpoints: None,
    };
    let mut wire = Vec::new();
    encode_metadata(&metadata, &mut wire).unwrap();
    wire.extend_from_slice(&[0x20, 0x01]); // 8193 payload bytes
    stream.write_all(&wire).await.unwrap();
    wait_for(|| public.portal.worker_count() == 0).await;
}

#[tokio::test]
async fn forward_requests_are_rejected_for_reverse_users() {
    let public = PublicServer::start(PublicConfig::new("portal")).await;
    let mut stream = TcpStream::connect(public.addr).await.unwrap();
    let header = RequestHeader {
        version: VLESS_VERSION,
        uuid: user_id(),
        addons: Addons::default(),
        command: RequestCommand::Tcp,
        destination: tcp_dest(SocketAddr::from(([127, 0, 0, 1], 9))),
    };
    let mut wire = Vec::new();
    encode_request_header(&header, &mut wire).unwrap();
    stream.write_all(&wire).await.unwrap();
    let mut response = Vec::new();
    timeout(WAIT, stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(response.is_empty());
    assert_eq!(public.portal.stats().active_sessions, 0);
}

#[tokio::test]
async fn control_codec_roundtrip_and_malformed_inputs() {
    use xrustcore_proxy::vless::reverse::{
        Control, ControlState, control_is_active, decode_control, encode_control, random_control,
    };

    for state in [ControlState::Active, ControlState::Drain] {
        let control = random_control(state).unwrap();
        assert!(!control.random.is_empty() && control.random.len() <= 64);
        let wire = encode_control(&control);
        let decoded = decode_control(&wire).unwrap();
        assert_eq!(decoded, control);
        assert_eq!(control_is_active(&decoded), state == ControlState::Active);
    }

    // Go proto.Marshal layout: DRAIN (field 1 varint 1) + random (field 99).
    let decoded = decode_control(&[0x08, 0x01, 0x9a, 0x06, 0x02, 0xaa, 0xbb]).unwrap();
    assert_eq!(
        decoded,
        Control {
            state: ControlState::Drain as i32,
            random: vec![0xaa, 0xbb],
        }
    );
    assert!(!control_is_active(&decoded));

    let decoded = decode_control(&[0x9a, 0x06, 0x01, 0x7f]).unwrap();
    assert!(control_is_active(&decoded));
    assert_eq!(decoded.random, vec![0x7f]);

    // Empty and unknown enum values remain non-panicking protobuf behavior.
    assert!(decode_control(&[]).is_ok());
    let unknown = decode_control(&[0x08, 0x07]).unwrap();
    assert!(!control_is_active(&unknown));

    for malformed in [
        &[0x9a][..],
        &[0x9a, 0x06][..],
        &[0x9a, 0x06, 0x05, 0x01][..],
        &[0x08][..],
        &[0x0b][..],
        &[
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
        ][..],
    ] {
        assert!(decode_control(malformed).is_err(), "{malformed:02x?}");
    }
}

#[tokio::test]
async fn intranet_survives_malformed_public_frames_and_reconnects() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fake_addr = listener.local_addr().unwrap();
    let fake = TaskGuard::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut header = vec![0u8; 19];
                if stream.read_exact(&mut header).await.is_err() {
                    return;
                }
                if stream.write_all(&[0, 0]).await.is_err() {
                    return;
                }
                // Malformed metadata length (> 512) closes this carrier.
                let _ = stream.write_all(&[0x02, 0x01]).await;
                let _ = stream.flush().await;
                let mut sink = [0u8; 64];
                let _ = timeout(Duration::from_millis(100), stream.read(&mut sink)).await;
            });
        }
    });
    let client = VlessClientConfig::new(user_id()).with_timeout(WAIT);
    let mut config = IntranetConfig::new("bridge", tcp_dest(fake_addr), client);
    config.worker_interval = Duration::from_millis(20);
    config.carrier_idle_timeout = Duration::from_millis(200);
    let dispatcher = Arc::new(ConnectorDispatcher::new(
        Arc::new(DirectConnector::default()),
        "bridge",
    ));
    let handle =
        IntranetWorker::from_dyn(Arc::new(DirectConnector::default()), dispatcher, config).spawn();
    wait_for(|| handle.connect_attempts() >= 2).await;
    assert!(handle.connect_successes() >= 1);
    assert!(!handle.is_cancelled());
    timeout(WAIT, handle.shutdown()).await.unwrap().unwrap();
    drop(fake);
}

#[tokio::test]
async fn reverse_config_from_proto_and_validation() {
    use xrustcore_proto::xray::app::proxyman::SniffingConfig;
    use xrustcore_proto::xray::proxy::vless::Reverse;

    let reverse = Reverse {
        tag: "portal".into(),
        sniffing: None,
    };
    let public = PublicConfig::from_proto(&reverse).unwrap();
    assert_eq!(public.tag, "portal");
    assert!(
        PublicConfig::from_proto(&Reverse {
            tag: String::new(),
            sniffing: None,
        })
        .is_err()
    );
    assert!(
        PublicConfig::from_proto(&Reverse {
            tag: "portal".into(),
            sniffing: Some(SniffingConfig::default()),
        })
        .is_err()
    );

    let client = VlessClientConfig::new(user_id());
    let intranet = IntranetConfig::from_proto(
        &Reverse {
            tag: "bridge".into(),
            sniffing: Some(SniffingConfig::default()),
        },
        tcp_dest(SocketAddr::from(([127, 0, 0, 1], 443))),
        client.clone(),
    )
    .unwrap();
    assert_eq!(intranet.tag, "bridge");
    assert!(intranet.sniffing.is_some());
    intranet.validate().unwrap();

    assert!(
        IntranetConfig::from_proto(
            &Reverse {
                tag: String::new(),
                sniffing: None,
            },
            tcp_dest(SocketAddr::from(([127, 0, 0, 1], 443))),
            client.clone(),
        )
        .is_err()
    );
    let mut invalid = IntranetConfig::new(
        "bridge",
        tcp_dest(SocketAddr::from(([127, 0, 0, 1], 443))),
        client.clone(),
    );
    invalid.server.network = Network::Udp;
    assert!(invalid.validate().is_err());
    let mut flow = IntranetConfig::new(
        "bridge",
        tcp_dest(SocketAddr::from(([127, 0, 0, 1], 443))),
        client,
    );
    flow.client.user.flow = Some("xtls-rprx-vision".into());
    assert!(flow.validate().is_ok());
    flow.client.user.flow = Some("unknown-flow".into());
    assert!(flow.validate().is_err());
}

#[tokio::test]
async fn intranet_control_malformed_isolated_and_drain_replaces_worker() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fake_addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let got_end = Arc::new(AtomicBool::new(false));
    let accepts_task = Arc::clone(&accepts);
    let got_end_task = Arc::clone(&got_end);
    let _fake = TaskGuard::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let index = accepts_task.fetch_add(1, Ordering::AcqRel);
            let got_end = Arc::clone(&got_end_task);
            tokio::spawn(async move {
                let mut header = vec![0u8; 19];
                if stream.read_exact(&mut header).await.is_err() {
                    return;
                }
                if stream.write_all(&[0, 0]).await.is_err() {
                    return;
                }
                if index == 0 {
                    let target = Destination {
                        network: Network::Udp,
                        address: Address::Domain("reverse".into()),
                        port: Port::default(),
                    };
                    let malformed = FrameMetadata {
                        session_id: 1,
                        status: SessionStatus::New,
                        option: FrameOption::DATA,
                        target: Some(target.clone()),
                        global_id: None,
                        endpoints: None,
                    };
                    let mut wire = Vec::new();
                    encode_frame(&malformed, Some(&[0x9a]), &mut wire).unwrap();
                    if stream.write_all(&wire).await.is_err() {
                        return;
                    }
                    let mut response = [0u8; 64];
                    if let Ok(Ok(read)) =
                        timeout(Duration::from_millis(500), stream.read(&mut response)).await
                        && read > 0
                    {
                        got_end.store(true, Ordering::Release);
                    }
                    let drain = random_control(ControlState::Drain).unwrap();
                    let payload = encode_control(&drain);
                    let valid = FrameMetadata {
                        session_id: 2,
                        status: SessionStatus::New,
                        option: FrameOption::DATA,
                        target: Some(target),
                        global_id: None,
                        endpoints: None,
                    };
                    let mut wire = Vec::new();
                    encode_frame(&valid, Some(&payload), &mut wire).unwrap();
                    let _ = stream.write_all(&wire).await;
                    let _ = stream.flush().await;
                }
                // Keep secondary carriers open until the handle is shut down.
                let mut sink = [0u8; 128];
                while stream.read(&mut sink).await.is_ok_and(|read| read > 0) {}
            });
        }
    });

    let client = VlessClientConfig::new(user_id()).with_timeout(WAIT);
    let mut config = IntranetConfig::new("bridge", tcp_dest(fake_addr), client);
    config.worker_interval = Duration::from_millis(20);
    config.carrier_idle_timeout = Duration::from_millis(500);
    let dispatcher = Arc::new(ConnectorDispatcher::new(
        Arc::new(DirectConnector::default()),
        "bridge",
    ));
    let handle =
        IntranetWorker::from_dyn(Arc::new(DirectConnector::default()), dispatcher, config).spawn();
    wait_for(|| got_end.load(Ordering::Acquire)).await;
    // TCP accept and the attempt counter both precede the response header.
    // Wait for the replacement carrier to finish the handshake and be published.
    wait_for(|| {
        accepts.load(Ordering::Acquire) >= 2
            && handle.connect_successes() >= 2
            && handle.active_workers() != 0
    })
    .await;
    assert_eq!(handle.active_workers(), 1);
    timeout(WAIT, handle.shutdown()).await.unwrap().unwrap();
}

#[tokio::test]
async fn public_open_stream_exposes_async_session_stream() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (public, handle, echo_addr, _echo) = start_stack(|_| {}, |_| {}, None).await;
    let mut stream = timeout(WAIT, public.portal.open_stream(tcp_dest(echo_addr), None))
        .await
        .unwrap()
        .unwrap();
    assert_ne!(stream.session_id(), 0);
    assert!(!stream.is_closed());
    stream.write_all(b"direct").await.unwrap();
    let mut reply = [0u8; 6];
    timeout(WAIT, stream.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"direct");
    stream.shutdown().await.unwrap();
    wait_for(|| public.portal.stats().active_sessions == 1).await;

    timeout(WAIT, handle.shutdown()).await.unwrap().unwrap();
    wait_for(|| public.portal.worker_count() == 0).await;
}
