use std::{
    error::Error,
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use tokio::net::UdpSocket;
use tokio::{net::TcpListener, time::timeout};
use xrustcore_net::{
    Destination, DialDiagnostics, DialOptions, SystemResolver, note_socket_protect_failure,
    set_dialer_controller, set_listener_controller, set_system_resolver, system_lookup,
    system_resolver,
};
#[cfg(unix)]
use xrustcore_net::{Network, SocketError, listen_tcp, listen_udp};

type TestResult = Result<(), Box<dyn Error>>;
const LIMIT: Duration = Duration::from_secs(3);

// Tests share the process-wide hooks, including while socket I/O is pending.
static HOOK_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct ResetHooks;

impl Drop for ResetHooks {
    fn drop(&mut self) {
        set_dialer_controller(None);
        set_listener_controller(None);
        set_system_resolver(None);
    }
}

#[cfg(unix)]
type DialerRecord = (std::os::fd::RawFd, Network, SocketAddr);
#[cfg(unix)]
type ListenerRecord = (std::os::fd::RawFd, Network, SocketAddr);

fn local(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

/// Checks whether `fd` still refers to a socket.
///
/// Another test runtime may open an epoll/eventfd between closing the refused
/// socket and this check and reuse the descriptor number, so a bare
/// `read_link(...).is_ok()` check would be racy. The socket-specific link
/// target distinguishes the leaked socket from runtime descriptors.
#[cfg(target_os = "linux")]
fn fd_is_open(fd: std::os::fd::RawFd) -> bool {
    std::fs::read_link(format!("/proc/self/fd/{fd}"))
        .is_ok_and(|target| target.to_string_lossy().starts_with("socket:"))
}

#[cfg(all(unix, not(target_os = "linux")))]
fn fd_is_open(_fd: std::os::fd::RawFd) -> bool {
    false
}

#[cfg(unix)]
fn into_attempts(error: SocketError) -> xrustcore_net::AddressAttempts {
    match error {
        SocketError::AttemptsFailed { attempts, .. } => attempts,
        other => panic!("expected AttemptsFailed, got {other:?}"),
    }
}

#[cfg(unix)]
fn assert_permission_denied(attempts: &xrustcore_net::AddressAttempts, expected: SocketAddr) {
    assert_eq!(attempts.0.len(), 1);
    assert_eq!(attempts.0[0].address, expected);
    assert_eq!(attempts.0[0].source.kind(), io::ErrorKind::PermissionDenied);
    assert!(
        attempts.0[0]
            .source
            .to_string()
            .contains("socket protection failed")
    );
}

#[cfg(unix)]
#[tokio::test]
async fn dialer_controller_receives_fd_network_and_target_for_tcp_and_udp() -> TestResult {
    let _lock = HOOK_LOCK.lock().await;
    let _reset = ResetHooks;

    let tcp_listener = TcpListener::bind(local(0)).await?;
    let tcp_target = tcp_listener.local_addr()?;
    let records: Arc<Mutex<Vec<DialerRecord>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = records.clone();
    set_dialer_controller(Some(Arc::new(move |fd, network, address| {
        assert!(fd >= 0);
        sink.lock().unwrap().push((fd, network, address));
        true
    })));

    let dest: Destination = format!("tcp:{tcp_target}").parse()?;
    let stream = DialOptions {
        connect_timeout: LIMIT,
        ..DialOptions::default()
    }
    .dial_tcp(&dest)
    .await?;
    let (server, _) = timeout(LIMIT, tcp_listener.accept()).await??;
    drop(server);
    let recorded = records.lock().unwrap().clone();
    assert_eq!(
        recorded,
        vec![(stream.as_raw_fd(), Network::Tcp, tcp_target)]
    );

    let udp_server = UdpSocket::bind(local(0)).await?;
    let udp_target = udp_server.local_addr()?;
    records.lock().unwrap().clear();
    let dest: Destination = format!("udp:{udp_target}").parse()?;
    let client = DialOptions {
        connect_timeout: LIMIT,
        ..DialOptions::default()
    }
    .dial_udp(&dest)
    .await?;
    let recorded = records.lock().unwrap().clone();
    assert_eq!(
        recorded,
        vec![(client.as_raw_fd(), Network::Udp, udp_target)]
    );
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn listener_controller_receives_fd_network_and_bind_address_for_tcp_and_udp() -> TestResult {
    let _lock = HOOK_LOCK.lock().await;
    let _reset = ResetHooks;

    let records: Arc<Mutex<Vec<ListenerRecord>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = records.clone();
    set_listener_controller(Some(Arc::new(move |fd, network, address| {
        assert!(fd >= 0);
        sink.lock().unwrap().push((fd, network, address));
        true
    })));

    let bind = local(0);
    let dest: Destination = format!("tcp:{bind}").parse()?;
    let tcp = listen_tcp(&dest).await?;
    let recorded = records.lock().unwrap().clone();
    assert_eq!(recorded, vec![(tcp.as_raw_fd(), Network::Tcp, bind)]);

    records.lock().unwrap().clear();
    let dest: Destination = format!("udp:{bind}").parse()?;
    let udp = listen_udp(&dest).await?;
    let recorded = records.lock().unwrap().clone();
    assert_eq!(recorded, vec![(udp.as_raw_fd(), Network::Udp, bind)]);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn dialer_refusal_aborts_tcp_and_udp_without_connecting() -> TestResult {
    let _lock = HOOK_LOCK.lock().await;
    let _reset = ResetHooks;

    let tcp_listener = TcpListener::bind(local(0)).await?;
    let tcp_target = tcp_listener.local_addr()?;
    let records: Arc<Mutex<Vec<DialerRecord>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = records.clone();
    set_dialer_controller(Some(Arc::new(move |fd, network, address| {
        sink.lock().unwrap().push((fd, network, address));
        false
    })));

    let dest: Destination = format!("tcp:{tcp_target}").parse()?;
    let error = DialOptions {
        connect_timeout: LIMIT,
        ..DialOptions::default()
    }
    .dial_tcp(&dest)
    .await
    .expect_err("controller refusal must fail the dial");
    let attempts = into_attempts(error);
    assert_permission_denied(&attempts, tcp_target);
    let recorded = records.lock().unwrap().clone();
    assert_eq!(recorded.len(), 1);
    assert!(recorded[0].0 >= 0);
    assert_eq!(recorded[0].1, Network::Tcp);
    assert_eq!(recorded[0].2, tcp_target);
    assert!(!fd_is_open(recorded[0].0), "refused socket must be closed");
    assert!(
        timeout(Duration::from_millis(100), tcp_listener.accept())
            .await
            .is_err(),
        "refused socket must not connect"
    );

    let udp_server = UdpSocket::bind(local(0)).await?;
    let udp_target = udp_server.local_addr()?;
    records.lock().unwrap().clear();
    let dest: Destination = format!("udp:{udp_target}").parse()?;
    let error = DialOptions {
        connect_timeout: LIMIT,
        ..DialOptions::default()
    }
    .dial_udp(&dest)
    .await
    .expect_err("controller refusal must fail the UDP dial");
    let attempts = into_attempts(error);
    assert_permission_denied(&attempts, udp_target);
    let recorded = records.lock().unwrap().clone();
    assert_eq!(recorded.len(), 1);
    assert!(recorded[0].0 >= 0);
    assert_eq!(recorded[0].1, Network::Udp);
    assert_eq!(recorded[0].2, udp_target);
    assert!(!fd_is_open(recorded[0].0), "refused socket must be closed");
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn listener_refusal_aborts_tcp_and_udp_before_bind() -> TestResult {
    let _lock = HOOK_LOCK.lock().await;
    let _reset = ResetHooks;

    let calls = Arc::new(Mutex::new(Vec::new()));
    let sink = calls.clone();
    set_listener_controller(Some(Arc::new(move |fd, network, address| {
        sink.lock().unwrap().push((fd, network, address));
        false
    })));

    let bind = local(0);
    let dest: Destination = format!("tcp:{bind}").parse()?;
    let error = listen_tcp(&dest)
        .await
        .expect_err("listener controller refusal must fail TCP listener");
    let attempts = into_attempts(error);
    assert_permission_denied(&attempts, bind);
    let recorded = calls.lock().unwrap().clone();
    assert_eq!(recorded.len(), 1);
    assert!(recorded[0].0 >= 0);
    assert_eq!(recorded[0].1, Network::Tcp);
    assert_eq!(recorded[0].2, bind);
    assert!(!fd_is_open(recorded[0].0));

    calls.lock().unwrap().clear();
    let dest: Destination = format!("udp:{bind}").parse()?;
    let error = listen_udp(&dest)
        .await
        .expect_err("listener controller refusal must fail UDP listener");
    let attempts = into_attempts(error);
    assert_permission_denied(&attempts, bind);
    let recorded = calls.lock().unwrap().clone();
    assert_eq!(recorded.len(), 1);
    assert!(recorded[0].0 >= 0);
    assert_eq!(recorded[0].1, Network::Udp);
    assert_eq!(recorded[0].2, bind);
    assert!(!fd_is_open(recorded[0].0));
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn dial_diagnostics_record_protect_results_and_order_without_changing_behavior() -> TestResult
{
    let _lock = HOOK_LOCK.lock().await;
    let _reset = ResetHooks;

    let listener = TcpListener::bind(local(0)).await?;
    let target = listener.local_addr()?;
    let records = Arc::new(Mutex::new(Vec::new()));
    let sink = records.clone();
    let diagnostics = DialDiagnostics::new(move |event| {
        sink.lock()
            .unwrap()
            .push(format!("{}:{}:{}", event.stage, event.status, event.detail));
    });

    // Successful controller result is logged once the socket exists and before
    // connect, and the dial still succeeds.
    set_dialer_controller(Some(Arc::new(move |fd, _, _| {
        assert!(fd >= 0);
        true
    })));
    let dest: Destination = format!("tcp:{target}").parse()?;
    let stream = DialOptions {
        connect_timeout: LIMIT,
        diagnostics: Some(diagnostics.clone()),
        ..DialOptions::default()
    }
    .dial_tcp(&dest)
    .await?;
    let (server, _) = timeout(LIMIT, listener.accept()).await??;
    drop(server);
    let joined = records.lock().unwrap().join("\n");
    assert!(
        joined.contains("protect:done:called=true result=true"),
        "{joined}"
    );
    assert!(
        joined.contains("options:ok:order=protect,socket_options,connect"),
        "{joined}"
    );
    assert!(joined.contains("connect:ok:transport=tcp"), "{joined}");

    // A false result and an embedder exception reason are distinguished.
    records.lock().unwrap().clear();
    set_dialer_controller(Some(Arc::new(|_, _, _| false)));
    let error = DialOptions {
        connect_timeout: LIMIT,
        diagnostics: Some(diagnostics.clone()),
        ..DialOptions::default()
    }
    .dial_tcp(&dest)
    .await
    .expect_err("controller refusal must fail");
    assert!(error.to_string().contains("socket protection failed"));
    let joined = records.lock().unwrap().join("\n");
    assert!(
        joined.contains("protect:done:called=true result=false reason=false"),
        "{joined}"
    );
    assert!(!joined.contains("connect:ok"), "{joined}");

    records.lock().unwrap().clear();
    set_dialer_controller(Some(Arc::new(|_, _, _| {
        note_socket_protect_failure("exception");
        false
    })));
    let _ = DialOptions {
        connect_timeout: LIMIT,
        diagnostics: Some(diagnostics),
        ..DialOptions::default()
    }
    .dial_tcp(&dest)
    .await
    .expect_err("exception must fail");
    let joined = records.lock().unwrap().join("\n");
    assert!(
        joined.contains("protect:done:called=true result=false reason=exception"),
        "{joined}"
    );
    let _ = stream;
    Ok(())
}

struct StaticResolver {
    calls: Arc<Mutex<Vec<(String, u16)>>>,
    addresses: Vec<SocketAddr>,
}

impl SystemResolver for StaticResolver {
    fn lookup(
        &self,
        host: String,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
        self.calls.lock().unwrap().push((host, port));
        let addresses = self.addresses.clone();
        Box::pin(async move { Ok(addresses) })
    }
}

struct FailingResolver;

impl SystemResolver for FailingResolver {
    fn lookup(
        &self,
        _host: String,
        _port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
        Box::pin(async {
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                "custom resolver failure",
            ))
        })
    }
}

#[tokio::test]
async fn system_resolver_hook_overrides_and_restores_default() -> TestResult {
    let _lock = HOOK_LOCK.lock().await;
    let _reset = ResetHooks;

    let calls = Arc::new(Mutex::new(Vec::new()));
    let expected = vec![local(5353)];
    let resolver = Arc::new(StaticResolver {
        calls: calls.clone(),
        addresses: expected.clone(),
    });
    set_system_resolver(Some(resolver));
    assert!(system_resolver().is_some());
    assert_eq!(system_lookup("resolver.invalid", 4321).await?, expected);
    assert_eq!(
        calls.lock().unwrap().clone(),
        vec![("resolver.invalid".to_owned(), 4321)]
    );

    set_system_resolver(Some(Arc::new(FailingResolver)));
    let error = system_lookup("unresolved.invalid", 53)
        .await
        .expect_err("installed resolver error must propagate");
    assert!(error.to_string().contains("custom resolver failure"));

    set_system_resolver(None);
    assert!(system_resolver().is_none());
    assert_eq!(
        system_lookup("127.0.0.1", 80).await?,
        vec![local(80)],
        "default resolver must be used when no hook is installed"
    );
    Ok(())
}

#[tokio::test]
async fn socket_resolution_uses_system_resolver_hook() -> TestResult {
    let _lock = HOOK_LOCK.lock().await;
    let _reset = ResetHooks;

    let listener = TcpListener::bind(local(0)).await?;
    let target = listener.local_addr()?;
    let calls = Arc::new(Mutex::new(Vec::new()));
    set_system_resolver(Some(Arc::new(StaticResolver {
        calls: calls.clone(),
        addresses: vec![target],
    })));

    let dest: Destination = "tcp:hooked.invalid:443".parse()?;
    let stream = DialOptions {
        connect_timeout: LIMIT,
        ..DialOptions::default()
    }
    .dial_tcp(&dest)
    .await?;
    let (server, _) = timeout(LIMIT, listener.accept()).await??;
    assert_eq!(stream.peer_addr()?, target);
    drop(server);
    assert_eq!(
        calls.lock().unwrap().clone(),
        vec![("hooked.invalid".to_owned(), 443)]
    );
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn happy_eyeballs_runs_controller_for_each_attempt() -> TestResult {
    let _lock = HOOK_LOCK.lock().await;
    let _reset = ResetHooks;

    let listener_a = TcpListener::bind(local(0)).await?;
    let listener_b = TcpListener::bind(local(0)).await?;
    let addr_a = listener_a.local_addr()?;
    let addr_b = listener_b.local_addr()?;
    assert_ne!(addr_a, addr_b);

    // First address is refused by the controller; the second attempt succeeds.
    let calls = Arc::new(Mutex::new(Vec::new()));
    let sink = calls.clone();
    set_dialer_controller(Some(Arc::new(move |fd, network, address| {
        assert!(fd >= 0);
        sink.lock().unwrap().push((fd, network, address));
        address != addr_a
    })));
    let resolver_calls = Arc::new(Mutex::new(Vec::new()));
    set_system_resolver(Some(Arc::new(StaticResolver {
        calls: resolver_calls.clone(),
        addresses: vec![addr_a, addr_b],
    })));

    let dest: Destination = "tcp:fallback.invalid:443".parse()?;
    let stream = DialOptions {
        connect_timeout: LIMIT,
        happy_eyeballs: true,
        ..DialOptions::default()
    }
    .dial_tcp(&dest)
    .await?;
    let (server, _) = timeout(LIMIT, listener_b.accept()).await??;
    assert_eq!(stream.peer_addr()?, addr_b);
    drop(server);
    let recorded = calls.lock().unwrap().clone();
    assert_eq!(recorded.len(), 2);
    assert_eq!(recorded[0].1, Network::Tcp);
    assert_eq!(recorded[0].2, addr_a);
    assert_eq!(recorded[1].1, Network::Tcp);
    assert_eq!(recorded[1].2, addr_b);
    assert_eq!(recorded[1].0, stream.as_raw_fd());
    if recorded[0].0 != stream.as_raw_fd() {
        // The second socket may reuse the first attempt's descriptor number.
        assert!(!fd_is_open(recorded[0].0));
    }
    assert!(
        timeout(Duration::from_millis(100), listener_a.accept())
            .await
            .is_err()
    );

    // Refusing every attempt reports each address with PermissionDenied.
    let listener_c = TcpListener::bind(local(0)).await?;
    let listener_d = TcpListener::bind(local(0)).await?;
    let addr_c = listener_c.local_addr()?;
    let addr_d = listener_d.local_addr()?;
    let refused = Arc::new(Mutex::new(Vec::new()));
    let sink = refused.clone();
    set_dialer_controller(Some(Arc::new(move |fd, network, address| {
        assert!(fd >= 0);
        sink.lock().unwrap().push((fd, network, address));
        false
    })));
    set_system_resolver(Some(Arc::new(StaticResolver {
        calls: Arc::new(Mutex::new(Vec::new())),
        addresses: vec![addr_c, addr_d],
    })));
    let dest: Destination = "tcp:all-refused.invalid:443".parse()?;
    let error = DialOptions {
        connect_timeout: LIMIT,
        happy_eyeballs: true,
        ..DialOptions::default()
    }
    .dial_tcp(&dest)
    .await
    .expect_err("all attempt refusals must fail the dial");
    let attempts = into_attempts(error);
    assert_eq!(attempts.0.len(), 2);
    for attempt in &attempts.0 {
        assert_eq!(attempt.source.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            attempt
                .source
                .to_string()
                .contains("socket protection failed")
        );
    }
    let attempted: Vec<SocketAddr> = attempts.0.iter().map(|attempt| attempt.address).collect();
    assert!(attempted.contains(&addr_c));
    assert!(attempted.contains(&addr_d));
    let recorded = refused.lock().unwrap().clone();
    assert_eq!(recorded.len(), 2);
    for (fd, network, address) in &recorded {
        assert!(*fd >= 0);
        assert_eq!(*network, Network::Tcp);
        assert!(*address == addr_c || *address == addr_d);
        assert!(!fd_is_open(*fd), "refused attempt must close its socket");
    }
    for listener in [&listener_c, &listener_d] {
        assert!(
            timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err(),
            "refused attempts must not connect"
        );
    }
    Ok(())
}
