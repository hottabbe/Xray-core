#![allow(dead_code, unreachable_pub)]

use std::{
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinHandle,
};
use xrustcore_route12d::{
    ClientHello, Config, Dispatcher, RouteConfig, RuntimeConfig, build_runtime_config,
    parse_client_hello, read_client_hello, route12_mac, serve,
};

pub const KEY_B64: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
pub const KEY2_B64: &str = "0101010101010101010101010101010101010101010101010101010101010101";
pub const KEY_ZERO: [u8; 32] = [0u8; 32];
pub const KEY_TWO: [u8; 32] = [1u8; 32];

pub fn record_of(typ: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(typ);
    out.extend_from_slice(&[3, 3]);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn ext(kind: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + data.len());
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

fn sni_ext(sni: &str) -> Vec<u8> {
    let name = sni.as_bytes();
    let mut data = Vec::with_capacity(5 + name.len());
    data.extend_from_slice(&((3 + name.len()) as u16).to_be_bytes());
    data.push(0);
    data.extend_from_slice(&(name.len() as u16).to_be_bytes());
    data.extend_from_slice(name);
    ext(0, &data)
}

/// Go `testHello` equivalent: TLS 1.2 offer with ALPN h2, EMS and optional
/// ticket / TLS 1.3 supported_versions entry. Returns one TLS record.
pub fn test_hello(sni: &str, sid: &[u8], include_tls13: bool, ticket: Option<&[u8]>) -> Vec<u8> {
    assert_eq!(sid.len(), 32);
    let mut extensions = Vec::new();
    if !sni.is_empty() {
        extensions.extend_from_slice(&sni_ext(sni));
    }
    extensions.extend_from_slice(&ext(16, &[0, 3, 2, b'h', b'2']));
    extensions.extend_from_slice(&ext(23, &[]));
    if let Some(t) = ticket {
        extensions.extend_from_slice(&ext(35, t));
    }
    if include_tls13 {
        extensions.extend_from_slice(&ext(43, &[4, 0x03, 0x04, 0x03, 0x03]));
    } else {
        extensions.extend_from_slice(&ext(43, &[2, 0x03, 0x03]));
    }
    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(&[0x11; 32]);
    body.push(32);
    body.extend_from_slice(sid);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&0xc02fu16.to_be_bytes());
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);
    let mut msg = vec![1, 0, 0, 0];
    msg[1..4].copy_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    msg.extend_from_slice(&body);
    record_of(22, &msg)
}

#[derive(Clone)]
pub struct Tls13OfferOpts {
    pub sni: String,
    pub sid: [u8; 32],
    pub alpn: Vec<&'static [u8]>,
    pub ticket: Option<Vec<u8>>,
    pub early_data: bool,
    pub psk: bool,
    pub versions: Vec<u16>,
    pub key_share: bool,
    pub random: [u8; 32],
}

impl Default for Tls13OfferOpts {
    fn default() -> Self {
        Self {
            sni: "entry.test".into(),
            sid: [0; 32],
            alpn: Vec::new(),
            ticket: None,
            early_data: false,
            psk: false,
            versions: vec![0x0304],
            key_share: true,
            random: [0x33; 32],
        }
    }
}

pub fn tls13_offer(opts: &Tls13OfferOpts) -> Vec<u8> {
    let mut extensions = Vec::new();
    if !opts.sni.is_empty() {
        extensions.extend_from_slice(&sni_ext(&opts.sni));
    }
    if !opts.alpn.is_empty() {
        let mut list = Vec::new();
        for p in &opts.alpn {
            list.push(p.len() as u8);
            list.extend_from_slice(p);
        }
        let mut data = (list.len() as u16).to_be_bytes().to_vec();
        data.extend_from_slice(&list);
        extensions.extend_from_slice(&ext(16, &data));
    }
    if let Some(t) = &opts.ticket {
        extensions.extend_from_slice(&ext(35, t));
    }
    if opts.early_data {
        extensions.extend_from_slice(&ext(42, &[]));
    }
    if opts.psk {
        extensions.extend_from_slice(&ext(41, &[0, 2, 0, 0]));
    }
    let versions: Vec<u8> = opts.versions.iter().flat_map(|v| v.to_be_bytes()).collect();
    let mut sv = vec![versions.len() as u8];
    sv.extend_from_slice(&versions);
    extensions.extend_from_slice(&ext(43, &sv));
    if opts.key_share {
        let mut share = vec![0, 36, 0, 29, 0, 32];
        share.extend_from_slice(&[9u8; 32]);
        extensions.extend_from_slice(&ext(51, &share));
    }
    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(&opts.random);
    body.push(32);
    body.extend_from_slice(&opts.sid);
    body.extend_from_slice(&8u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xc0, 0x2f]);
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);
    let mut msg = vec![1, 0, 0, 0];
    msg[1..4].copy_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    msg.extend_from_slice(&body);
    record_of(22, &msg)
}

/// Sign the last ClientHello record in place (valid 32-byte SID at offset 39).
pub fn sign_record(record: &mut [u8], key: &[u8; 32], bucket: i64) {
    let hello = parse_client_hello(&record[5..]).expect("valid test ClientHello");
    let tag = route12_mac(
        key,
        bucket,
        hello.raw,
        hello.session_id_offset,
        hello.session_id.len(),
    )
    .unwrap();
    let off = 5 + hello.session_id_offset;
    record[off..off + 32].copy_from_slice(&tag);
}

pub fn signed_test_hello(
    sni: &str,
    key: &[u8; 32],
    bucket: i64,
    ticket: Option<&[u8]>,
    include_tls13: bool,
) -> Vec<u8> {
    let mut rec = test_hello(sni, &[0u8; 32], include_tls13, ticket);
    sign_record(&mut rec, key, bucket);
    rec
}

pub fn signed_tls13_offer(opts: &Tls13OfferOpts, key: &[u8; 32], bucket: i64) -> Vec<u8> {
    let mut rec = tls13_offer(opts);
    sign_record(&mut rec, key, bucket);
    rec
}

pub fn now_bucket() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        / 30
}

pub fn tls12_server_hello_custom(
    sid: &[u8],
    suite: u16,
    comp: u8,
    extensions: &[u8],
    extra_in_record: &[u8],
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(&[0x22; 32]);
    body.push(sid.len() as u8);
    body.extend_from_slice(sid);
    body.extend_from_slice(&suite.to_be_bytes());
    body.push(comp);
    if !extensions.is_empty() {
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(extensions);
    }
    let mut msg = vec![2, 0, 0, 0];
    msg[1..4].copy_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    msg.extend_from_slice(&body);
    let mut payload = msg;
    payload.extend_from_slice(extra_in_record);
    record_of(22, &payload)
}

pub fn tls12_valid_extensions() -> Vec<u8> {
    let mut extensions = Vec::new();
    extensions.extend_from_slice(&ext(23, &[]));
    extensions.extend_from_slice(&ext(16, &[0, 3, 2, b'h', b'2']));
    extensions
}

pub fn server_hello_tls12(sid: &[u8], full: bool) -> Vec<u8> {
    let mut wire = tls12_server_hello_custom(sid, 0xc02f, 0, &tls12_valid_extensions(), &[]);
    if !full {
        wire.extend_from_slice(&record_of(20, &[1]));
    }
    wire
}

pub fn new_session_ticket_record(ticket: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&1u32.to_be_bytes()); // lifetime hint
    body.extend_from_slice(&(ticket.len() as u16).to_be_bytes());
    body.extend_from_slice(ticket);
    let mut msg = vec![4, 0, 0, 0];
    msg[1..4].copy_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    msg.extend_from_slice(&body);
    record_of(22, &msg)
}

pub fn resume_flight(sid: &[u8], marker: &[u8]) -> Vec<u8> {
    let mut wire = server_hello_tls12(sid, true);
    wire.extend_from_slice(&new_session_ticket_record(&[1, 2, 3]));
    wire.extend_from_slice(&record_of(20, &[1]));
    wire.extend_from_slice(marker);
    wire
}

pub fn tls13_server_hello(
    sid: &[u8],
    suite: u16,
    random: [u8; 32],
    extensions: &[u8],
    extra_trailing_in_record: &[u8],
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(&random);
    body.push(sid.len() as u8);
    body.extend_from_slice(sid);
    body.extend_from_slice(&suite.to_be_bytes());
    body.push(0);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(extensions);
    let mut msg = vec![2, 0, 0, 0];
    msg[1..4].copy_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    msg.extend_from_slice(&body);
    let mut payload = msg;
    payload.extend_from_slice(extra_trailing_in_record);
    record_of(22, &payload)
}

pub fn tls13_valid_extensions() -> Vec<u8> {
    let mut ext_bytes = Vec::new();
    ext_bytes.extend_from_slice(&[0, 43, 0, 2, 3, 4]);
    ext_bytes.extend_from_slice(&[0, 51, 0, 36, 0, 29, 0, 32]);
    ext_bytes.extend_from_slice(&[9u8; 32]);
    ext_bytes
}

pub fn hrr_random() -> [u8; 32] {
    [
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8,
        0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8,
        0x33, 0x9c,
    ]
}

pub fn base_config() -> Config {
    Config {
        listen: "127.0.0.1:443".into(),
        routes: vec![RouteConfig {
            sni: "site.test".into(),
            target: "127.0.0.1:1".into(),
            local: "127.0.0.1:2".into(),
            key: KEY_B64.into(),
            direct: String::new(),
        }],
        ..Config::default()
    }
}

pub fn runtime_config(mut cfg: Config, target: SocketAddr, local: SocketAddr) -> RuntimeConfig {
    cfg.routes[0].target = target.to_string();
    cfg.routes[0].local = local.to_string();
    build_runtime_config(cfg).unwrap()
}

pub fn private_tempdir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}

type BoxFut = Pin<Box<dyn Future<Output = ()> + Send>>;

pub struct MockServer {
    pub addr: SocketAddr,
    pub hits: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub async fn spawn_mock<F>(handler: F) -> MockServer
where
    F: Fn(TcpStream, usize) -> BoxFut + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_task = hits.clone();
    let handler = Arc::new(handler);
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let index = hits_task.fetch_add(1, Ordering::SeqCst);
            let handler = handler.clone();
            tokio::spawn(async move {
                handler(stream, index).await;
            });
        }
    });
    MockServer { addr, hits, task }
}

pub async fn spawn_marker(
    marker: &'static [u8],
    want: usize,
) -> (MockServer, Arc<Mutex<Vec<Vec<u8>>>>) {
    let captured = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let captured_task = captured.clone();
    let mock = spawn_mock(move |mut stream, index| {
        let captured = captured_task.clone();
        Box::pin(async move {
            let mut buf = vec![0u8; want];
            if stream.read_exact(&mut buf).await.is_ok() {
                {
                    let mut guard = captured.lock().unwrap();
                    if guard.len() <= index {
                        guard.resize(index + 1, Vec::new());
                    }
                    guard[index] = buf;
                }
                let _ = stream.write_all(marker).await;
            }
            let _ = stream.shutdown().await;
        })
    })
    .await;
    (mock, captured)
}

pub async fn spawn_echo() -> (MockServer, Arc<Mutex<Vec<Vec<u8>>>>) {
    let captured = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let captured_task = captured.clone();
    let mock = spawn_mock(move |mut stream, index| {
        let captured = captured_task.clone();
        Box::pin(async move {
            {
                let mut guard = captured.lock().unwrap();
                if guard.len() <= index {
                    guard.resize(index + 1, Vec::new());
                }
            }
            let mut buf = [0u8; 8192];
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        captured.lock().unwrap()[index].extend_from_slice(&buf[..n]);
                        if stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = stream.shutdown().await;
        })
    })
    .await;
    (mock, captured)
}

pub struct CapturedHello {
    pub prefix: Vec<u8>,
    pub raw: Vec<u8>,
    pub sni: Option<String>,
    pub session_id: Vec<u8>,
}

/// Local private-branch mock: reads one ClientHello, invokes `responder`
/// (returning bytes to send, or None to close immediately), captures the
/// hello, then echoes subsequent client bytes.
pub async fn spawn_local<F>(responder: F) -> (MockServer, Arc<Mutex<Vec<CapturedHello>>>)
where
    F: Fn(&ClientHello<'_>) -> Option<Vec<u8>> + Send + Sync + 'static,
{
    let hellos = Arc::new(Mutex::new(Vec::<CapturedHello>::new()));
    let hellos_task = hellos.clone();
    let responder = Arc::new(responder);
    let mock = spawn_mock(move |mut stream, _index| {
        let hellos = hellos_task.clone();
        let responder = responder.clone();
        Box::pin(async move {
            let Ok((prefix, raw)) = read_client_hello(&mut stream, 16, 84 << 10, 65536).await
            else {
                return;
            };
            let Ok(parsed) = parse_client_hello(&raw) else {
                return;
            };
            let sni = parsed.sni.map(str::to_owned);
            let session_id = parsed.session_id.to_vec();
            let response = responder(&parsed);
            hellos.lock().unwrap().push(CapturedHello {
                prefix,
                raw,
                sni,
                session_id,
            });
            let Some(response) = response else {
                let _ = stream.shutdown().await;
                return;
            };
            if stream.write_all(&response).await.is_err() {
                return;
            }
            let mut buf = [0u8; 8192];
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = stream.shutdown().await;
        })
    })
    .await;
    (mock, hellos)
}

pub async fn spawn_local_tls12(
    marker: &'static [u8],
) -> (MockServer, Arc<Mutex<Vec<CapturedHello>>>) {
    spawn_local(move |hello| {
        let mut response = server_hello_tls12(hello.session_id, true);
        response.extend_from_slice(marker);
        Some(response)
    })
    .await
}

pub struct ServerHandle {
    pub addr: SocketAddr,
    pub shutdown: watch::Sender<bool>,
    pub task: JoinHandle<io::Result<()>>,
}

pub async fn start_server(dispatcher: Arc<Dispatcher>) -> ServerHandle {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown, rx) = watch::channel(false);
    let task = tokio::spawn(serve(listener, dispatcher, rx));
    ServerHandle {
        addr,
        shutdown,
        task,
    }
}

pub async fn start_server_with_config(cfg: RuntimeConfig) -> ServerHandle {
    start_server(Arc::new(Dispatcher::new(Arc::new(cfg)))).await
}

pub async fn shutdown_server(handle: ServerHandle) {
    let _ = handle.shutdown.send(true);
    let res = tokio::time::timeout(Duration::from_secs(3), handle.task)
        .await
        .expect("server shutdown timed out")
        .expect("server task panicked");
    res.unwrap();
}

pub async fn connect(addr: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect(addr).await.unwrap();
    let _ = stream.set_nodelay(true);
    stream
}

pub async fn read_exact_timeout(stream: &mut TcpStream, len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut buf))
        .await
        .expect("read timed out")
        .expect("unexpected EOF");
    buf
}

pub async fn read_to_eof_timeout(stream: &mut TcpStream, dur: Duration) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match tokio::time::timeout(dur, stream.read(&mut buf)).await {
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "read_to_end timed out",
                ));
            }
            Ok(Ok(0)) => return Ok(out),
            Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
            Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionReset => return Ok(out),
            Ok(Err(e)) => return Err(e),
        }
    }
}

pub struct ChildProcess {
    pub child: Option<std::process::Child>,
    pub addr: SocketAddr,
    pub lines: Arc<Mutex<Vec<String>>>,
}

impl ChildProcess {
    pub fn terminate(&mut self) -> std::process::ExitStatus {
        let Some(child) = self.child.as_mut() else {
            panic!("no child");
        };
        let pid = child.id().to_string();
        let _ = std::process::Command::new("kill")
            .args(["-TERM", &pid])
            .status();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(Some(status)) = child.try_wait() {
                self.child = None;
                return status;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                self.child = None;
                panic!("process did not exit after SIGTERM: {pid}");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    pub fn wait_exit(&mut self, timeout: Duration) -> Option<std::process::ExitStatus> {
        let child = self.child.as_mut()?;
        let deadline = std::time::Instant::now() + timeout;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    self.child = None;
                    return Some(status);
                }
                Ok(None) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                _ => return None,
            }
        }
    }
}

impl Drop for ChildProcess {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
            self.child = None;
        }
    }
}

/// Spawn `route12d -config <path>` (Rust or Go binary), wait for its
/// `route12d listening on ADDR with N route(s)` log line and return the
/// parsed address. Remaining stderr lines are collected in `lines`.
pub fn spawn_listening_binary(bin: &str, config: &std::path::Path) -> ChildProcess {
    use std::{
        io::{BufRead, BufReader},
        process::{Command, Stdio},
    };
    let mut child = Command::new(bin)
        .arg("-config")
        .arg(config)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn {bin}: {e}"));
    let stderr = child.stderr.take().unwrap();
    let lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let lines_thread = lines.clone();
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        let reader = BufReader::new(stderr);
        for line in reader.lines().map_while(Result::ok) {
            lines_thread.lock().unwrap().push(line.clone());
            let _ = tx.send(line);
        }
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut addr = None;
    while addr.is_none() {
        let now = std::time::Instant::now();
        if now >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let collected = lines.lock().unwrap().join("\n");
            panic!("did not observe listening log; stderr:\n{collected}");
        }
        let Ok(line) = rx.recv_timeout(deadline - now) else {
            continue;
        };
        if let Some(pos) = line.find("route12d listening on ") {
            let rest = &line[pos + "route12d listening on ".len()..];
            let addr_str = rest.split(" with ").next().unwrap_or(rest);
            addr = Some(addr_str.parse::<SocketAddr>().unwrap_or_else(|e| {
                panic!("bad listening address {addr_str:?} in line {line:?}: {e}")
            }));
        }
    }
    ChildProcess {
        child: Some(child),
        addr: addr.unwrap(),
        lines,
    }
}
