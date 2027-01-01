use super::{
    natpmp::NatPmpGateway,
    upnp::{self, parse_description},
    *,
};
use std::{
    collections::HashMap,
    net::Ipv4Addr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinHandle,
    time::{sleep, timeout},
};

async fn wait_until(mut predicate: impl FnMut() -> bool) {
    timeout(Duration::from_secs(3), async {
        loop {
            if predicate() {
                return;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("condition not reached");
}

#[test]
fn config_defaults_and_negative_values_are_exact() {
    let defaults = PortMapConfig::from_seconds(0, 0).unwrap();
    assert_eq!(defaults.timeout, Duration::from_secs(10));
    assert_eq!(defaults.lifetime, Duration::from_secs(10 * 60));
    let err = PortMapConfig::from_seconds(-1, 0).unwrap_err();
    assert_eq!(
        err.to_string(),
        "invalid port mapping config: timeout must not be negative"
    );
    let err = PortMapConfig::from_seconds(0, -5).unwrap_err();
    assert_eq!(
        err.to_string(),
        "invalid port mapping config: lifetime must not be negative"
    );
    let custom = PortMapConfig::from_seconds(3, 7).unwrap();
    assert_eq!(custom.timeout, Duration::from_secs(3));
    assert_eq!(custom.lifetime, Duration::from_secs(7));
    let zero = PortMapConfig {
        timeout: Duration::ZERO,
        lifetime: Duration::ZERO,
    }
    .with_defaults()
    .unwrap();
    assert_eq!(zero, defaults);
}

fn empty_discovery() -> DiscoveryOptions {
    DiscoveryOptions {
        ssdp_targets: Vec::new(),
        ssdp_wait: Duration::from_millis(10),
        natpmp_targets: Vec::new(),
        default_gateway: None,
    }
}

#[tokio::test]
async fn invalid_internal_ports_are_rejected_before_discovery() {
    for port in [-2, 0, 65536] {
        let error = PortMapper::new_with_options(port, PortMapConfig::default(), empty_discovery())
            .await
            .err()
            .unwrap();
        assert_eq!(
            error.to_string(),
            format!("invalid port mapping config: invalid internal port {port}")
        );
    }
}

struct FakeGateway {
    kind: &'static str,
    device: IpAddr,
    external: IpAddr,
    mapped: u16,
    fail_delete: bool,
    delete_calls: Arc<AtomicUsize>,
}

impl FakeGateway {
    fn new(kind: &'static str, device: &str, external: &str) -> Self {
        Self {
            kind,
            device: device.parse().unwrap(),
            external: external.parse().unwrap(),
            mapped: 4567,
            fail_delete: false,
            delete_calls: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl Gateway for FakeGateway {
    fn kind(&self) -> &'static str {
        self.kind
    }

    fn device_address(&self) -> IpAddr {
        self.device
    }

    fn get_external_address<'a>(
        &'a self,
        _timeout: Duration,
        _cancel: CancellationToken,
    ) -> GatewayFuture<'a, IpAddr> {
        let external = self.external;
        Box::pin(async move { Ok(external) })
    }

    fn add_port_mapping<'a>(
        &'a self,
        _timeout: Duration,
        _protocol: &'a str,
        _internal_port: u16,
        _description: &'a str,
        _lifetime: Duration,
        _cancel: CancellationToken,
    ) -> GatewayFuture<'a, u16> {
        let mapped = self.mapped;
        Box::pin(async move { Ok(mapped) })
    }

    fn delete_port_mapping<'a>(
        &'a self,
        _timeout: Duration,
        _protocol: &'a str,
        _internal_port: u16,
        _cancel: CancellationToken,
    ) -> GatewayFuture<'a, ()> {
        self.delete_calls.fetch_add(1, Ordering::SeqCst);
        let fail = self.fail_delete;
        Box::pin(async move {
            if fail {
                Err(PortMapError::new("delete failed"))
            } else {
                Ok(())
            }
        })
    }
}

#[test]
fn gateway_selection_prefers_last_and_matching_default_gateway() {
    let a: Arc<dyn Gateway> = Arc::new(FakeGateway::new("A", "192.168.1.1", "203.0.113.1"));
    let b: Arc<dyn Gateway> = Arc::new(FakeGateway::new("B", "10.0.0.1", "203.0.113.2"));
    let c: Arc<dyn Gateway> = Arc::new(FakeGateway::new("C", "192.168.1.1", "203.0.113.3"));
    assert_eq!(
        select_gateway(vec![a.clone(), b.clone(), c.clone()], None)
            .unwrap()
            .kind(),
        "C"
    );
    assert_eq!(
        select_gateway(
            vec![a.clone(), b.clone(), c.clone()],
            Some("192.168.1.1".parse().unwrap())
        )
        .unwrap()
        .kind(),
        "C"
    );
    assert_eq!(
        select_gateway(
            vec![a.clone(), b.clone(), c.clone()],
            Some("10.0.0.1".parse().unwrap())
        )
        .unwrap()
        .kind(),
        "B"
    );
    assert_eq!(
        select_gateway(
            vec![b.clone(), a.clone(), c.clone()],
            Some("192.168.1.1".parse().unwrap())
        )
        .unwrap()
        .kind(),
        "C"
    );
}

#[tokio::test]
async fn mapper_rejects_unusable_external_addresses_and_close_is_best_effort() {
    for external in ["0.0.0.0", "127.0.0.1", "::", "::1"] {
        let gateway: Arc<dyn Gateway> = Arc::new(FakeGateway::new("UPnP", "192.168.1.1", external));
        let error = PortMapper::new_with_gateway(1234, PortMapConfig::default(), gateway)
            .await
            .err()
            .unwrap();
        assert!(
            error
                .to_string()
                .contains("gateway returned unusable external address"),
            "{error}"
        );
    }
    let fake = Arc::new(FakeGateway::new(
        "UPnP",
        "192.168.1.1",
        "::ffff:203.0.113.9",
    ));
    let gateway: Arc<dyn Gateway> = fake.clone();
    let mapper = PortMapper::new_with_gateway(
        1234,
        PortMapConfig {
            timeout: Duration::from_secs(1),
            lifetime: Duration::from_secs(30),
        },
        gateway,
    )
    .await
    .unwrap();
    assert_eq!(
        mapper.external_addr(),
        Some("203.0.113.9:4567".parse().unwrap())
    );
    assert_eq!(mapper.internal_port(), 1234);
    assert_eq!(mapper.lifetime(), Duration::from_secs(30));
    mapper.close().await.unwrap();
    assert_eq!(fake.delete_calls.load(Ordering::SeqCst), 1);

    let failing = Arc::new(FakeGateway {
        fail_delete: true,
        ..FakeGateway::new("UPnP", "192.168.1.1", "203.0.113.10")
    });
    let gateway: Arc<dyn Gateway> = failing.clone();
    let mapper = PortMapper::new_with_gateway(1234, PortMapConfig::default(), gateway)
        .await
        .unwrap();
    assert!(mapper.close().await.is_err());
    assert_eq!(failing.delete_calls.load(Ordering::SeqCst), 1);
}

#[derive(Clone)]
struct NatPmpMock(Arc<NatPmpMockInner>);

struct NatPmpMockInner {
    external_ip: Mutex<[u8; 4]>,
    mapped_port: AtomicU16,
    result_code: AtomicU16,
    silent: AtomicBool,
    requests: Mutex<Vec<Vec<u8>>>,
    deletes: Mutex<Vec<(u16, u16, u32)>>,
}

impl Default for NatPmpMock {
    fn default() -> Self {
        Self(Arc::new(NatPmpMockInner {
            external_ip: Mutex::new([203, 0, 113, 10]),
            mapped_port: AtomicU16::new(0),
            result_code: AtomicU16::new(0),
            silent: AtomicBool::new(false),
            requests: Mutex::new(Vec::new()),
            deletes: Mutex::new(Vec::new()),
        }))
    }
}

impl NatPmpMock {
    fn requests(&self) -> Vec<Vec<u8>> {
        self.0.requests.lock().unwrap().clone()
    }

    fn deletes(&self) -> Vec<(u16, u16, u32)> {
        self.0.deletes.lock().unwrap().clone()
    }

    fn map_request_count(&self) -> usize {
        self.requests()
            .iter()
            .filter(|request| request.len() >= 2 && request[1] == 1)
            .count()
    }
}

async fn spawn_natpmp_mock() -> (SocketAddr, NatPmpMock, JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let mock = NatPmpMock::default();
    let state = mock.clone();
    let task = tokio::spawn(async move {
        let mut buffer = [0u8; 128];
        loop {
            let Ok((length, peer)) = socket.recv_from(&mut buffer).await else {
                break;
            };
            let request = buffer[..length].to_vec();
            state.0.requests.lock().unwrap().push(request.clone());
            if state.0.silent.load(Ordering::SeqCst) || request.len() < 2 {
                continue;
            }
            let opcode = request[1];
            let response = if opcode == 0 && request.len() == 2 {
                let mut response = vec![0, 0x80];
                response
                    .extend_from_slice(&state.0.result_code.load(Ordering::SeqCst).to_be_bytes());
                response.extend_from_slice(&1u32.to_be_bytes());
                response.extend_from_slice(&*state.0.external_ip.lock().unwrap());
                response
            } else if (opcode == 1 || opcode == 2) && request.len() == 12 {
                let internal = u16::from_be_bytes([request[4], request[5]]);
                let suggested = u16::from_be_bytes([request[6], request[7]]);
                let lifetime =
                    u32::from_be_bytes([request[8], request[9], request[10], request[11]]);
                if lifetime == 0 {
                    state
                        .0
                        .deletes
                        .lock()
                        .unwrap()
                        .push((internal, suggested, lifetime));
                }
                let configured = state.0.mapped_port.load(Ordering::SeqCst);
                let mapped = if lifetime == 0 {
                    0
                } else if configured != 0 {
                    configured
                } else {
                    suggested
                };
                let mut response = vec![0, opcode | 0x80];
                response
                    .extend_from_slice(&state.0.result_code.load(Ordering::SeqCst).to_be_bytes());
                response.extend_from_slice(&1u32.to_be_bytes());
                response.extend_from_slice(&internal.to_be_bytes());
                response.extend_from_slice(&mapped.to_be_bytes());
                response.extend_from_slice(&lifetime.to_be_bytes());
                response
            } else {
                continue;
            };
            let _ = socket.send_to(&response, peer).await;
        }
    });
    (addr, mock, task)
}

fn natpmp_discovery(addr: SocketAddr) -> DiscoveryOptions {
    DiscoveryOptions {
        ssdp_targets: Vec::new(),
        ssdp_wait: Duration::from_millis(10),
        natpmp_targets: vec![addr],
        default_gateway: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    }
}

#[tokio::test]
async fn natpmp_discovery_mapping_renewal_and_delete_on_close() {
    let (addr, mock, task) = spawn_natpmp_mock().await;
    mock.0.mapped_port.store(41000, Ordering::SeqCst);
    let gateway = discover_gateway_with(Duration::from_secs(1), natpmp_discovery(addr))
        .await
        .unwrap();
    assert_eq!(gateway.kind(), "NAT-PMP");
    assert_eq!(gateway.device_address(), IpAddr::V4(Ipv4Addr::LOCALHOST));

    let mapper = PortMapper::new_with_gateway(
        4321,
        PortMapConfig {
            timeout: Duration::from_secs(1),
            lifetime: Duration::from_secs(120),
        },
        gateway,
    )
    .await
    .unwrap();
    assert_eq!(mapper.internal_port(), 4321);
    assert_eq!(mapper.lifetime(), Duration::from_secs(120));
    assert_eq!(mapper.gateway_type(), "NAT-PMP");
    assert_eq!(
        mapper.external_addr(),
        Some("203.0.113.10:41000".parse().unwrap())
    );

    let mapping = mock
        .requests()
        .into_iter()
        .find(|request| request.len() == 12 && request[1] == 1)
        .unwrap();
    assert_eq!(u16::from_be_bytes([mapping[4], mapping[5]]), 4321);
    assert!((10000..65535).contains(&u16::from_be_bytes([mapping[6], mapping[7]])));
    assert_eq!(
        u32::from_be_bytes([mapping[8], mapping[9], mapping[10], mapping[11]]),
        120
    );

    assert!(!mapper.renew().await.unwrap());
    mock.0.mapped_port.store(41001, Ordering::SeqCst);
    assert!(mapper.renew().await.unwrap());
    assert_eq!(
        mapper.external_addr(),
        Some("203.0.113.10:41001".parse().unwrap())
    );
    assert!(!mapper.renew().await.unwrap());

    mapper.close().await.unwrap();
    assert_eq!(mock.deletes(), vec![(4321, 0, 0)]);
    mapper.close().await.unwrap();
    assert_eq!(mock.deletes().len(), 1);
    task.abort();
}

#[tokio::test]
async fn natpmp_error_response_and_timeout_and_cancel() {
    let (addr, mock, task) = spawn_natpmp_mock().await;
    mock.0.result_code.store(3, Ordering::SeqCst);
    let gateway = NatPmpGateway::new(addr);
    let error = gateway
        .get_external_address(Duration::from_secs(1), CancellationToken::new())
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "Non-zero result code 3");

    mock.0.result_code.store(0, Ordering::SeqCst);
    mock.0.silent.store(true, Ordering::SeqCst);
    let started = std::time::Instant::now();
    let error = gateway
        .get_external_address(Duration::from_millis(120), CancellationToken::new())
        .await
        .unwrap_err();
    assert!(error.to_string().contains("Timed out"), "{error}");
    assert!(started.elapsed() < Duration::from_secs(1));

    let cancel = CancellationToken::new();
    let trigger = cancel.clone();
    let canceller = tokio::spawn(async move {
        sleep(Duration::from_millis(30)).await;
        trigger.cancel();
    });
    let started = std::time::Instant::now();
    let error = gateway
        .get_external_address(Duration::from_secs(5), cancel)
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "cancelled");
    assert!(started.elapsed() < Duration::from_millis(500));
    canceller.await.unwrap();
    task.abort();
}

#[tokio::test]
async fn natpmp_ignores_truncated_wrong_source_wrong_opcode_and_duplicates() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server.local_addr().unwrap();
    let wrong = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let task = tokio::spawn(async move {
        let mut buffer = [0u8; 64];
        let (length, peer) = server.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..length], &[0, 0]);
        let valid = [0u8, 0x80, 0, 0, 0, 0, 0, 1, 203, 0, 113, 77];
        wrong.send_to(&valid, peer).await.unwrap();
        server.send_to(&[0, 0x80, 0, 0], peer).await.unwrap();
        let mut wrong_opcode = valid;
        wrong_opcode[1] = 0x81;
        server.send_to(&wrong_opcode, peer).await.unwrap();
        sleep(Duration::from_millis(10)).await;
        server.send_to(&valid, peer).await.unwrap();
        server.send_to(&valid, peer).await.unwrap();
    });
    let gateway = NatPmpGateway::new(server_addr);
    let ip = timeout(
        Duration::from_secs(1),
        gateway.get_external_address(Duration::from_secs(1), CancellationToken::new()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(ip, "203.0.113.77".parse::<IpAddr>().unwrap());
    task.await.unwrap();
}

#[tokio::test]
async fn discovery_timeout_returns_no_nat_found() {
    let (addr, mock, task) = spawn_natpmp_mock().await;
    mock.0.silent.store(true, Ordering::SeqCst);
    let started = std::time::Instant::now();
    let error = discover_gateway_with(Duration::from_millis(120), natpmp_discovery(addr))
        .await
        .err()
        .unwrap();
    assert!(error.to_string().contains("no NAT found"), "{error}");
    assert!(started.elapsed() < Duration::from_secs(1));
    task.abort();
}

#[test]
fn upnp_description_parses_services_and_resolves_urls() {
    let xml = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <URLBase>http://127.0.0.1:8080/base/</URLBase>
  <device>
    <serviceList>
      <service>
        <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
        <controlURL>ctl/ip1</controlURL>
      </service>
      <service>
        <serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType>
        <controlURL>/ctl/ip2</controlURL>
      </service>
      <service>
        <serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType>
        <controlURL>ppp/ctl</controlURL>
      </service>
      <service>
        <serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType>
        <controlURL>/ignored</controlURL>
      </service>
    </serviceList>
  </device>
</root>"#;
    let parsed = parse_description(xml, "http://127.0.0.1:8080/desc.xml").unwrap();
    assert_eq!(parsed.url_base.host, "127.0.0.1");
    assert_eq!(parsed.url_base.port, 8080);
    let services: Vec<_> = parsed
        .services
        .iter()
        .map(|service| {
            (
                service.service_type.as_str(),
                service.control_url.path.as_str(),
            )
        })
        .collect();
    assert_eq!(
        services,
        vec![
            (
                "urn:schemas-upnp-org:service:WANIPConnection:1",
                "/base/ctl/ip1"
            ),
            ("urn:schemas-upnp-org:service:WANIPConnection:2", "/ctl/ip2"),
            (
                "urn:schemas-upnp-org:service:WANPPPConnection:1",
                "/base/ppp/ctl"
            ),
        ]
    );

    let relative = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device><serviceList><service>
    <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
    <controlURL>ctl</controlURL>
  </service></serviceList></device>
</root>"#;
    let parsed = parse_description(relative, "http://127.0.0.1:1234/loc/desc.xml").unwrap();
    assert_eq!(parsed.services[0].control_url.host, "127.0.0.1");
    assert_eq!(parsed.services[0].control_url.port, 1234);
    assert_eq!(parsed.services[0].control_url.path, "/loc/ctl");

    assert!(parse_description("<root><device>", "http://127.0.0.1/d").is_err());
    assert_eq!(upnp::xml_escape("a<&>b"), "a&lt;&amp;&gt;b");
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResponseKind {
    Normal,
    Chunked,
    NoLength,
    Oversize,
}

#[derive(Clone, Debug)]
struct RecordedRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: String,
}

struct UpnpState {
    requests: Mutex<Vec<RecordedRequest>>,
    service_type: Mutex<String>,
    control_path: Mutex<String>,
    external_ip: Mutex<String>,
    description: Mutex<Option<String>>,
    desc_response: Mutex<ResponseKind>,
    soap_response: Mutex<ResponseKind>,
    desc_status: AtomicU16,
    soap_status: AtomicU16,
    desc_delay: Mutex<Duration>,
    soap_delay: Mutex<Duration>,
    soap_fault: AtomicBool,
    soap_body: Mutex<Option<String>>,
    nat_status_fields: Mutex<String>,
}

struct MockUpnp {
    addr: SocketAddr,
    state: Arc<UpnpState>,
    task: JoinHandle<()>,
}

impl MockUpnp {
    async fn spawn() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(UpnpState {
            requests: Mutex::new(Vec::new()),
            service_type: Mutex::new("urn:schemas-upnp-org:service:WANIPConnection:1".into()),
            control_path: Mutex::new("/control".into()),
            external_ip: Mutex::new("203.0.113.20".into()),
            description: Mutex::new(None),
            desc_response: Mutex::new(ResponseKind::Normal),
            soap_response: Mutex::new(ResponseKind::Normal),
            desc_status: AtomicU16::new(200),
            soap_status: AtomicU16::new(200),
            desc_delay: Mutex::new(Duration::ZERO),
            soap_delay: Mutex::new(Duration::ZERO),
            soap_fault: AtomicBool::new(false),
            soap_body: Mutex::new(None),
            nat_status_fields: Mutex::new(
                "<NewRSIPAvailable>0</NewRSIPAvailable><NewNATEnabled>1</NewNATEnabled>".into(),
            ),
        });
        let task_state = state.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let state = task_state.clone();
                if handle_http(stream, state).await.is_err() {
                    continue;
                }
            }
        });
        Self { addr, state, task }
    }

    fn location(&self) -> String {
        format!("http://{}/desc.xml", self.addr)
    }
}

impl Drop for MockUpnp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn request_description(state: &UpnpState) -> String {
    if let Some(custom) = state.description.lock().unwrap().clone() {
        return custom;
    }
    let service_type = state.service_type.lock().unwrap().clone();
    let control = state.control_path.lock().unwrap().clone();
    format!(
        "<?xml version=\"1.0\"?><root xmlns=\"urn:schemas-upnp-org:device-1-0\"><device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType><friendlyName>mock</friendlyName><serviceList><service><serviceType>{service_type}</serviceType><serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId><controlURL>{control}</controlURL></service></serviceList></device></root>"
    )
}

fn soap_envelope(body: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body>{body}</s:Body></s:Envelope>"
    )
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &str,
    kind: ResponseKind,
) {
    let reason = if status == 200 { "OK" } else { "Error" };
    match kind {
        ResponseKind::Normal => {
            let header = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(header.as_bytes()).await;
            let _ = stream.write_all(body.as_bytes()).await;
        }
        ResponseKind::Chunked => {
            let header = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(header.as_bytes()).await;
            let bytes = body.as_bytes();
            let split = bytes.len() / 2;
            for chunk in [&bytes[..split], &bytes[split..]] {
                if !chunk.is_empty() {
                    let head = format!("{:x}\r\n", chunk.len());
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(chunk).await;
                    let _ = stream.write_all(b"\r\n").await;
                }
            }
            let _ = stream.write_all(b"0\r\n\r\n").await;
        }
        ResponseKind::NoLength => {
            let header = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(header.as_bytes()).await;
            let _ = stream.write_all(body.as_bytes()).await;
        }
        ResponseKind::Oversize => {
            let header = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: 999999999\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(header.as_bytes()).await;
        }
    }
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

async fn handle_http(mut stream: TcpStream, state: Arc<UpnpState>) -> std::io::Result<()> {
    let mut raw = Vec::new();
    let mut buffer = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut buffer).await?;
        if n == 0 {
            return Ok(());
        }
        raw.extend_from_slice(&buffer[..n]);
        if let Some(pos) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if raw.len() > 64 * 1024 {
            return Ok(());
        }
    }
    let head = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();
    let mut headers = HashMap::new();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let key = name.trim().to_ascii_lowercase();
            let value = value.trim().to_string();
            if key == "content-length" {
                content_length = value.parse().unwrap_or(0);
            }
            headers.insert(key, value);
        }
    }
    while raw.len() < header_end + content_length {
        let n = stream.read(&mut buffer).await?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buffer[..n]);
    }
    let body = String::from_utf8_lossy(
        &raw[header_end..header_end + content_length.min(raw.len() - header_end)],
    )
    .to_string();
    state.requests.lock().unwrap().push(RecordedRequest {
        method: method.clone(),
        path: path.clone(),
        headers: headers.clone(),
        body: body.clone(),
    });

    if method == "GET" && path == "/desc.xml" {
        let delay = *state.desc_delay.lock().unwrap();
        if !delay.is_zero() {
            sleep(delay).await;
        }
        let status = state.desc_status.load(Ordering::SeqCst);
        let kind = *state.desc_response.lock().unwrap();
        let body = request_description(&state);
        write_http_response(&mut stream, status, "text/xml", &body, kind).await;
        return Ok(());
    }
    if method == "POST" && path == *state.control_path.lock().unwrap() {
        let delay = *state.soap_delay.lock().unwrap();
        if !delay.is_zero() {
            sleep(delay).await;
        }
        let kind = *state.soap_response.lock().unwrap();
        if state.soap_fault.load(Ordering::SeqCst) {
            let fault = soap_envelope(
                "<s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError><errorCode>718</errorCode><errorDescription>Conflict</errorDescription></UPnPError></detail></s:Fault>",
            );
            write_http_response(&mut stream, 500, "text/xml", &fault, kind).await;
            return Ok(());
        }
        let status = state.soap_status.load(Ordering::SeqCst);
        let custom_body = state.soap_body.lock().unwrap().clone();
        if let Some(custom) = custom_body {
            write_http_response(&mut stream, status, "text/xml", &custom, kind).await;
            return Ok(());
        }
        let soap_action = headers
            .get("soapaction")
            .map(|value| value.trim_matches('"'))
            .unwrap_or("");
        let action = soap_action
            .split_once('#')
            .map(|(_, action)| action)
            .unwrap_or("");
        let service_type = state.service_type.lock().unwrap().clone();
        let fields = match action {
            "GetNATRSIPStatus" => state.nat_status_fields.lock().unwrap().clone(),
            "GetExternalIPAddress" => {
                let external = state.external_ip.lock().unwrap();
                format!("<NewExternalIPAddress>{external}</NewExternalIPAddress>")
            }
            _ => String::new(),
        };
        let body = soap_envelope(&format!(
            "<u:{action}Response xmlns:u=\"{service_type}\">{fields}</u:{action}Response>"
        ));
        write_http_response(&mut stream, status, "text/xml", &body, kind).await;
        return Ok(());
    }
    write_http_response(
        &mut stream,
        404,
        "text/plain",
        "not found",
        ResponseKind::Normal,
    )
    .await;
    Ok(())
}

async fn spawn_ssdp_mock(
    location: String,
) -> (SocketAddr, Arc<Mutex<Vec<String>>>, JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let recorded = requests.clone();
    let task = tokio::spawn(async move {
        let mut buffer = [0u8; 2048];
        loop {
            let Ok((length, peer)) = socket.recv_from(&mut buffer).await else {
                break;
            };
            let text = String::from_utf8_lossy(&buffer[..length]).to_string();
            recorded.lock().unwrap().push(text);
            let response = format!(
                "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nST: upnp:rootdevice\r\nUSN: uuid:mock::upnp:rootdevice\r\nLOCATION: {location}\r\n\r\n"
            );
            let _ = socket.send_to(response.as_bytes(), peer).await;
        }
    });
    (addr, requests, task)
}

fn upnp_discovery(ssdp: SocketAddr, wait: Duration, _timeout: Duration) -> DiscoveryOptions {
    DiscoveryOptions {
        ssdp_targets: vec![ssdp],
        ssdp_wait: wait,
        natpmp_targets: Vec::new(),
        default_gateway: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    }
}

async fn discover_upnp(
    mock: &MockUpnp,
    wait: Duration,
    timeout: Duration,
) -> Result<Arc<dyn Gateway>, PortMapError> {
    let (ssdp, _requests, ssdp_task) = spawn_ssdp_mock(mock.location()).await;
    let result = discover_gateway_with(timeout, upnp_discovery(ssdp, wait, timeout)).await;
    ssdp_task.abort();
    result
}

#[tokio::test]
async fn upnp_ssdp_discovery_service_variants_soap_actions_and_escaping() {
    for service_type in [
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "urn:schemas-upnp-org:service:WANIPConnection:2",
        "urn:schemas-upnp-org:service:WANPPPConnection:1",
    ] {
        let mock = MockUpnp::spawn().await;
        *mock.state.service_type.lock().unwrap() = service_type.into();
        let (ssdp, ssdp_requests, ssdp_task) = spawn_ssdp_mock(mock.location()).await;
        let options = upnp_discovery(ssdp, Duration::from_millis(80), Duration::from_secs(1));
        let gateway = discover_gateway_with(Duration::from_secs(1), options)
            .await
            .unwrap();
        assert_eq!(gateway.kind(), "UPnP");
        assert_eq!(gateway.device_address(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        let searches = ssdp_requests.lock().unwrap().clone();
        let combined = searches.join("\n");
        assert!(combined.contains("ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1"));
        assert!(combined.contains("ST: urn:schemas-upnp-org:device:InternetGatewayDevice:2"));
        assert!(combined.contains("ST: ssdp:all"));
        assert!(combined.contains("MAN: \"ssdp:discover\""));
        assert!(combined.contains("HOST: 239.255.255.250:1900"));

        let mapper = PortMapper::new_with_gateway(
            4321,
            PortMapConfig {
                timeout: Duration::from_secs(1),
                lifetime: Duration::from_secs(120),
            },
            gateway.clone(),
        )
        .await
        .unwrap();
        assert_eq!(mapper.gateway_type(), "UPnP");
        let external = mapper.external_addr().unwrap();
        assert_eq!(external.ip(), "203.0.113.20".parse::<IpAddr>().unwrap());
        assert!((10000..65535).contains(&external.port()));
        mapper.close().await.unwrap();

        let requests = mock.state.requests.lock().unwrap().clone();
        assert_eq!(
            requests[1].headers.get("soapaction").unwrap(),
            &format!("\"{service_type}#GetNATRSIPStatus\"")
        );
        let add = requests
            .iter()
            .find(|request| {
                request
                    .headers
                    .get("soapaction")
                    .is_some_and(|value| value.contains("#AddPortMapping"))
            })
            .unwrap();
        assert_eq!(add.method, "POST");
        assert_eq!(add.path, "/control");
        assert_eq!(
            add.headers.get("soapaction").unwrap(),
            &format!("\"{service_type}#AddPortMapping\"")
        );
        assert_eq!(
            add.headers.get("content-type").unwrap(),
            "text/xml; charset=\"utf-8\""
        );
        assert!(add.body.contains("NewRemoteHost></NewRemoteHost>"));
        assert!(add.body.contains(&format!(
            "<NewExternalPort>{}</NewExternalPort>",
            external.port()
        )));
        assert!(add.body.contains("<NewProtocol>UDP</NewProtocol>"));
        assert!(add.body.contains("<NewInternalPort>4321</NewInternalPort>"));
        assert!(
            add.body
                .contains("<NewInternalClient>127.0.0.1</NewInternalClient>")
        );
        assert!(add.body.contains("<NewEnabled>1</NewEnabled>"));
        assert!(
            add.body
                .contains("<NewPortMappingDescription>hysteria-realm</NewPortMappingDescription>")
        );
        assert!(
            add.body
                .contains("<NewLeaseDuration>120</NewLeaseDuration>")
        );

        let get_external = requests
            .iter()
            .find(|request| {
                request
                    .headers
                    .get("soapaction")
                    .is_some_and(|value| value.contains("#GetExternalIPAddress"))
            })
            .unwrap();
        assert_eq!(
            get_external.headers.get("soapaction").unwrap(),
            &format!("\"{service_type}#GetExternalIPAddress\"")
        );
        assert!(get_external.body.contains("<u:GetExternalIPAddress"));

        let delete = requests
            .iter()
            .find(|request| {
                request
                    .headers
                    .get("soapaction")
                    .is_some_and(|value| value.contains("#DeletePortMapping"))
            })
            .unwrap();
        assert_eq!(
            delete.headers.get("soapaction").unwrap(),
            &format!("\"{service_type}#DeletePortMapping\"")
        );
        assert!(delete.body.contains(&format!(
            "<NewExternalPort>{}</NewExternalPort>",
            external.port()
        )));
        assert!(delete.body.contains("<NewProtocol>UDP</NewProtocol>"));
        ssdp_task.abort();
    }

    let mock = MockUpnp::spawn().await;
    let gateway = discover_upnp(&mock, Duration::from_millis(50), Duration::from_secs(1))
        .await
        .unwrap();
    let port = gateway
        .add_port_mapping(
            Duration::from_secs(1),
            "udp",
            9999,
            "a<&>\"b",
            Duration::from_secs(60),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!((10000..65535).contains(&port));
    let requests = mock.state.requests.lock().unwrap().clone();
    let add = requests
        .iter()
        .find(|request| {
            request
                .headers
                .get("soapaction")
                .is_some_and(|value| value.contains("#AddPortMapping"))
        })
        .unwrap();
    assert!(add.body.contains("a&lt;&amp;&gt;\"b"));
}

#[tokio::test]
async fn upnp_discovery_requires_a_valid_nat_enabled_status() {
    let mock = MockUpnp::spawn().await;
    for (fields, enabled) in [
        (
            "<NewRSIPAvailable>no</NewRSIPAvailable><NewNATEnabled>yes</NewNATEnabled>",
            true,
        ),
        (
            "<NewRSIPAvailable>1</NewRSIPAvailable><NewNATEnabled>0</NewNATEnabled>",
            false,
        ),
        (
            "<NewRSIPAvailable>unknown</NewRSIPAvailable><NewNATEnabled>1</NewNATEnabled>",
            false,
        ),
        ("<NewNATEnabled>1</NewNATEnabled>", false),
    ] {
        *mock.state.nat_status_fields.lock().unwrap() = fields.into();
        let result = discover_upnp(&mock, Duration::from_millis(40), Duration::from_secs(1)).await;
        assert_eq!(result.is_ok(), enabled, "{fields}");
    }
}

#[tokio::test]
async fn upnp_chunked_and_no_length_responses_parse() {
    for kind in [ResponseKind::Chunked, ResponseKind::NoLength] {
        let mock = MockUpnp::spawn().await;
        *mock.state.desc_response.lock().unwrap() = kind;
        *mock.state.soap_response.lock().unwrap() = kind;
        let gateway = discover_upnp(&mock, Duration::from_millis(50), Duration::from_secs(1))
            .await
            .unwrap();
        let mapper = PortMapper::new_with_gateway(
            4321,
            PortMapConfig {
                timeout: Duration::from_secs(1),
                lifetime: Duration::from_secs(60),
            },
            gateway,
        )
        .await
        .unwrap();
        let external = mapper.external_addr().unwrap();
        assert_eq!(external.ip(), "203.0.113.20".parse::<IpAddr>().unwrap());
        assert!((10000..65535).contains(&external.port()));
        mapper.close().await.unwrap();
    }
}

#[tokio::test]
async fn upnp_description_http_errors_malformed_xml_oversize_and_timeout() {
    let mock = MockUpnp::spawn().await;
    mock.state.desc_status.store(500, Ordering::SeqCst);
    assert!(
        discover_upnp(&mock, Duration::from_millis(40), Duration::from_secs(1))
            .await
            .is_err()
    );
    drop(mock);

    let mock = MockUpnp::spawn().await;
    *mock.state.description.lock().unwrap() = Some("<root><device>".into());
    assert!(
        discover_upnp(&mock, Duration::from_millis(40), Duration::from_secs(1))
            .await
            .is_err()
    );
    drop(mock);

    let mock = MockUpnp::spawn().await;
    *mock.state.desc_response.lock().unwrap() = ResponseKind::Oversize;
    assert!(
        discover_upnp(&mock, Duration::from_millis(40), Duration::from_secs(1))
            .await
            .is_err()
    );
    drop(mock);

    let mock = MockUpnp::spawn().await;
    *mock.state.desc_delay.lock().unwrap() = Duration::from_millis(500);
    let started = std::time::Instant::now();
    let result = discover_upnp(&mock, Duration::from_millis(30), Duration::from_millis(180)).await;
    assert!(result.is_err());
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn upnp_soap_errors_and_malformed_responses_fail_mapping() {
    let mock = MockUpnp::spawn().await;
    let gateway = discover_upnp(&mock, Duration::from_millis(40), Duration::from_secs(1))
        .await
        .unwrap();
    mock.state.soap_status.store(500, Ordering::SeqCst);
    let error = PortMapper::new_with_gateway(
        4321,
        PortMapConfig {
            timeout: Duration::from_secs(1),
            lifetime: Duration::from_secs(60),
        },
        gateway,
    )
    .await
    .err()
    .unwrap();
    assert!(
        error.to_string().contains("add port mapping failed"),
        "{error}"
    );
    assert!(error.to_string().contains("HTTP 500"), "{error}");

    let mock = MockUpnp::spawn().await;
    let gateway = discover_upnp(&mock, Duration::from_millis(40), Duration::from_secs(1))
        .await
        .unwrap();
    mock.state.soap_fault.store(true, Ordering::SeqCst);
    let error = PortMapper::new_with_gateway(
        4321,
        PortMapConfig {
            timeout: Duration::from_secs(1),
            lifetime: Duration::from_secs(60),
        },
        gateway,
    )
    .await
    .err()
    .unwrap();
    assert!(error.to_string().contains("SOAP fault"), "{error}");

    let mock = MockUpnp::spawn().await;
    let gateway = discover_upnp(&mock, Duration::from_millis(40), Duration::from_secs(1))
        .await
        .unwrap();
    *mock.state.soap_body.lock().unwrap() = Some("<broken".into());
    assert!(
        PortMapper::new_with_gateway(
            4321,
            PortMapConfig {
                timeout: Duration::from_secs(1),
                lifetime: Duration::from_secs(60),
            },
            gateway,
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn port_map_session_renews_and_removes_on_shutdown() {
    let (addr, mock, task) = spawn_natpmp_mock().await;
    mock.0.mapped_port.store(42000, Ordering::SeqCst);
    let gateway = discover_gateway_with(Duration::from_secs(1), natpmp_discovery(addr))
        .await
        .unwrap();
    let mapper = Arc::new(
        PortMapper::new_with_gateway(
            5555,
            PortMapConfig {
                timeout: Duration::from_secs(1),
                lifetime: Duration::from_secs(1),
            },
            gateway,
        )
        .await
        .unwrap(),
    );
    let session = PortMapSession::start(mapper.clone());
    wait_until(|| mock.map_request_count() >= 2).await;
    mock.0.mapped_port.store(42001, Ordering::SeqCst);
    wait_until(|| {
        mapper
            .external_addr()
            .is_some_and(|addr| addr.port() == 42001)
    })
    .await;
    session.shutdown().await;
    assert_eq!(mock.deletes(), vec![(5555, 0, 0)]);
    task.abort();
}
