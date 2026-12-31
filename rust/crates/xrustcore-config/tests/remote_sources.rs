use std::{
    fs,
    io::{self, Cursor, Read, Write},
    net::{SocketAddr, TcpListener},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use flate2::{Compression, write::GzEncoder};
use serde_json::json;
use xrustcore_config::{
    ConfigError, ConfigSource, ConfigValue, FormatArg, LoadOptions, load_source, load_sources,
    merge_sources,
};
use xrustcore_util::input::CONFIG_LIMIT;

const CONFIG_JSON: &str = r#"{"stats":{}}"#;

fn load_source_json(source: &str, selection: FormatArg) -> Result<ConfigValue, ConfigError> {
    let mut stdin = Cursor::new(Vec::<u8>::new());
    load_source(source, selection, &LoadOptions::default(), &mut stdin)
}

fn response(status: u16, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let reason = match status {
        200 => "OK",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Status",
    };
    let mut bytes = format!("HTTP/1.1 {status} {reason}\r\n").into_bytes();
    for (name, value) in headers {
        bytes.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    bytes.extend_from_slice(b"\r\n");
    bytes.extend_from_slice(body);
    bytes
}

fn response_with_body(status: u16, body: &[u8]) -> Vec<u8> {
    response(status, &[("Content-Length", &body.len().to_string())], body)
}

fn handle_connection<S: Read + Write>(
    stream: &mut S,
    index: usize,
    handler: &impl Fn(usize, &str) -> Vec<u8>,
    requests: &Mutex<Vec<String>>,
) {
    let mut request = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        if request.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(read) => request.extend_from_slice(&chunk[..read]),
        }
        if request.len() > 64 * 1024 {
            break;
        }
    }
    let text = String::from_utf8_lossy(&request).into_owned();
    requests.lock().unwrap().push(text.clone());
    let reply = handler(index, &text);
    if !reply.is_empty() {
        let _ = stream.write_all(&reply);
        let _ = stream.flush();
    }
}

struct ServerHandle {
    requests: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl ServerHandle {
    fn new(
        requests: Arc<Mutex<Vec<String>>>,
        stop: Arc<AtomicBool>,
        handle: JoinHandle<()>,
    ) -> Self {
        Self {
            requests,
            stop,
            handle: Some(handle),
        }
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take()
            && handle.join().is_err()
            && !thread::panicking()
        {
            panic!("test server thread panicked");
        }
    }
}

struct TcpServer {
    addr: SocketAddr,
    server: ServerHandle,
}

impl TcpServer {
    fn start<F>(handler: F) -> Self
    where
        F: Fn(usize, &str) -> Vec<u8> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback server");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let addr = listener.local_addr().expect("listener address");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let thread_requests = Arc::clone(&requests);
        let thread_stop = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            let mut index = 0usize;
            while !thread_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        handle_connection(&mut stream, index, &handler, &thread_requests);
                        index += 1;
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            server: ServerHandle::new(requests, stop, handle),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    fn requests(&self) -> Vec<String> {
        self.server.requests()
    }
}

#[cfg(unix)]
struct UnixServer {
    server: ServerHandle,
}

#[cfg(unix)]
impl UnixServer {
    fn start<F>(path: &Path, handler: F) -> Self
    where
        F: Fn(usize, &str) -> Vec<u8> + Send + 'static,
    {
        use std::os::unix::net::UnixListener;

        let listener = UnixListener::bind(path).expect("bind Unix socket");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let thread_requests = Arc::clone(&requests);
        let thread_stop = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            let mut index = 0usize;
            while !thread_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        handle_connection(&mut stream, index, &handler, &thread_requests);
                        index += 1;
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            server: ServerHandle::new(requests, stop, handle),
        }
    }

    fn requests(&self) -> Vec<String> {
        self.server.requests()
    }
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("xrc-{}-{}-{}", std::process::id(), prefix, id));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn http_source_follows_redirects_and_decodes_auto_format() {
    let server = TcpServer::start(|index, _| {
        if index == 0 {
            response(302, &[("Location", "/final.json")], b"")
        } else {
            response_with_body(200, CONFIG_JSON.as_bytes())
        }
    });
    let url = server.url("/start.json");
    let loaded = load_source_json(&url, FormatArg::Auto).expect("redirected source");
    assert_eq!(loaded.into_json().unwrap(), json!({"stats": {}}));
    let requests = server.requests();
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert!(
        requests[0].starts_with("GET /start.json HTTP/1.1\r\n"),
        "{}",
        requests[0]
    );
    assert!(
        requests[1].starts_with("GET /final.json HTTP/1.1\r\n"),
        "{}",
        requests[1]
    );
    assert!(requests[0].contains("Connection: close\r\n"));
    assert!(!requests[1].contains("Connection: close\r\n"));
    assert!(requests[1].contains(&format!("Referer: {url}\r\n")));
}

#[test]
fn http_redirect_loops_stop_after_ten_requests() {
    let server = TcpServer::start(|_, _| response(302, &[("Location", "/loop.json")], b""));
    let error = load_source_json(&server.url("/loop.json"), FormatArg::Auto)
        .expect_err("redirect loop fails");
    assert!(matches!(error, ConfigError::Remote { .. }));
    let text = error.to_string();
    assert!(text.contains("failed to dial to "), "{text}");
    assert!(text.contains("stopped after 10 redirects"), "{text}");
    assert_eq!(server.requests().len(), 10);
}

#[test]
fn http_non_200_and_missing_location_report_go_status_errors() {
    let server = TcpServer::start(|_, request| {
        if request.starts_with("GET /missing.json") {
            response_with_body(404, b"not found")
        } else if request.starts_with("GET /redirect.json") {
            response(302, &[], b"")
        } else {
            response(204, &[], b"")
        }
    });
    let error = load_source_json(&server.url("/missing.json"), FormatArg::Auto)
        .expect_err("404 is an error");
    assert!(
        matches!(&error, ConfigError::Remote { origin, .. } if origin.ends_with("/missing.json"))
    );
    assert!(
        error
            .to_string()
            .contains("unexpected HTTP status code: 404"),
        "{error}"
    );
    let error = load_source_json(&server.url("/redirect.json"), FormatArg::Auto)
        .expect_err("302 without Location is not a redirect");
    assert!(
        error
            .to_string()
            .contains("unexpected HTTP status code: 302"),
        "{error}"
    );
    let error = load_source_json(&server.url("/empty.json"), FormatArg::Auto)
        .expect_err("Go requires status 200 exactly");
    assert!(
        error
            .to_string()
            .contains("unexpected HTTP status code: 204"),
        "{error}"
    );
}

#[test]
fn http_oversized_responses_are_bounded_by_config_limit() {
    let server = TcpServer::start(|_, request| {
        if request.starts_with("GET /length.json") {
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                CONFIG_LIMIT + 1
            )
            .into_bytes()
        } else {
            let mut bytes = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
            bytes.extend_from_slice(format!("{:x}\r\n", CONFIG_LIMIT + 1).as_bytes());
            bytes.resize(bytes.len() + CONFIG_LIMIT + 1, b' ');
            bytes.extend_from_slice(b"\r\n0\r\n\r\n");
            bytes
        }
    });
    let expected = format!("input exceeds {CONFIG_LIMIT} bytes");
    for path in ["/length.json", "/chunked.json"] {
        let error = load_source_json(&server.url(path), FormatArg::Auto)
            .expect_err("oversized response fails");
        let text = error.to_string();
        assert!(text.contains("failed to read HTTP response"), "{text}");
        assert!(text.contains(&expected), "{text}");
    }
}

#[test]
fn http_truncated_responses_are_read_errors() {
    let server = TcpServer::start(|_, request| {
        if request.starts_with("GET /length.json") {
            let mut bytes = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n".to_vec();
            bytes.extend_from_slice(b"{\"stats\":");
            bytes
        } else {
            let mut bytes = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
            bytes.extend_from_slice(b"64\r\n{\"stats\":");
            bytes
        }
    });
    for path in ["/length.json", "/chunked.json"] {
        let error = load_source_json(&server.url(path), FormatArg::Auto)
            .expect_err("truncated response fails");
        let text = error.to_string();
        assert!(text.contains("failed to read HTTP response"), "{text}");
        assert!(text.contains("unexpected EOF"), "{text}");
    }
}

#[test]
fn http_chunked_and_gzip_responses_decode_normally() {
    let gzip_body = {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(CONFIG_JSON.as_bytes()).unwrap();
        encoder.finish().unwrap()
    };
    let server = TcpServer::start(move |_, request| {
        if request.starts_with("GET /chunked.json") {
            let mut bytes = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
            bytes.extend_from_slice(b"4\r\n{\"st\r\n");
            bytes.extend_from_slice(b"8\r\nats\":{}}\r\n");
            bytes.extend_from_slice(b"0\r\n\r\n");
            bytes
        } else {
            let mut bytes = format!(
                "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
                gzip_body.len()
            )
            .into_bytes();
            bytes.extend_from_slice(&gzip_body);
            bytes
        }
    });
    for path in ["/chunked.json", "/gzip.json"] {
        let loaded = load_source_json(&server.url(path), FormatArg::Auto)
            .unwrap_or_else(|error| panic!("{path}: {error}"));
        assert_eq!(loaded.into_json().unwrap(), json!({"stats": {}}));
    }
}

#[test]
fn http_dial_and_invalid_url_errors_include_go_context() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let url = format!("http://{addr}/config.json");
    let error = load_source_json(&url, FormatArg::Auto).expect_err("connection refused");
    assert!(matches!(&error, ConfigError::Remote { origin, .. } if origin == &url));
    let text = error.to_string();
    assert!(text.contains(&format!("failed to dial to {url}")), "{text}");

    let error = load_source_json("http://[::1", FormatArg::Json).expect_err("invalid URL");
    let text = error.to_string();
    assert!(text.contains("invalid URL: http://[::1"), "{text}");
}

#[test]
fn merges_local_and_remote_sources_in_order() {
    let dir = TempDir::new("merge");
    let local = dir.path().join("base.json");
    fs::write(
        &local,
        r#"{
            "log": {"loglevel": "debug"},
            "env": {"A": "1"},
            "inbounds": [{"tag": "in", "protocol": "socks", "port": 1080}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        }"#,
    )
    .unwrap();
    let remote_body = br#"{
        "log": {"loglevel": "warning"},
        "env": {"B": "2"},
        "inbounds": [{"tag": "in", "protocol": "socks", "port": 1081}]
    }"#;
    let server = TcpServer::start(move |_, _| response_with_body(200, remote_body));
    let local_source = ConfigSource::new(local.to_string_lossy(), FormatArg::Auto).unwrap();
    let remote_url = server.url("/override.json");
    let remote_source = ConfigSource::new(&remote_url, FormatArg::Auto).unwrap();
    let sources = [local_source, remote_source];
    let mut stdin = Cursor::new(Vec::<u8>::new());
    let merged = load_sources(&sources, &LoadOptions::default(), &mut stdin)
        .expect("local + remote merge")
        .into_json()
        .unwrap();
    assert_eq!(merged["log"], json!({"loglevel": "warning"}));
    assert_eq!(merged["env"], json!({"A": "1", "B": "2"}));
    assert_eq!(merged["inbounds"][0]["port"], 1081);
    assert_eq!(merged["inbounds"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        merged["outbounds"],
        json!([{"tag": "direct", "protocol": "freedom"}])
    );

    let mut stdin = Cursor::new(Vec::<u8>::new());
    let dumped = merge_sources(&sources, &LoadOptions::default(), &mut stdin)
        .expect("merge_sources fetches remote too")
        .into_json()
        .unwrap();
    assert_eq!(dumped, merged);
}

#[cfg(unix)]
#[test]
fn unix_socket_sources_support_canonical_direct_and_deprecated_forms() {
    let dir = TempDir::new("unix");
    let socket = dir.path().join("config.sock");
    let server = UnixServer::start(&socket, |_, _| {
        response_with_body(200, CONFIG_JSON.as_bytes())
    });
    let socket_text = socket.to_string_lossy().into_owned();

    let loaded = load_source_json(&format!("{socket_text}:/config.json"), FormatArg::Auto)
        .expect("direct socket with HTTP path");
    assert_eq!(loaded.into_json().unwrap(), json!({"stats": {}}));

    let loaded = load_source_json(&socket_text, FormatArg::Json).expect("direct socket root path");
    assert_eq!(loaded.into_json().unwrap(), json!({"stats": {}}));

    let loaded = load_source_json(
        &format!("http+unix://{socket_text}/config.json"),
        FormatArg::Auto,
    )
    .expect("deprecated http+unix with HTTP path");
    assert_eq!(loaded.into_json().unwrap(), json!({"stats": {}}));

    let loaded = load_source_json(&format!("http+unix://{socket_text}"), FormatArg::Json)
        .expect("deprecated http+unix root path");
    assert_eq!(loaded.into_json().unwrap(), json!({"stats": {}}));

    let requests = server.requests();
    assert_eq!(requests.len(), 4, "{requests:?}");
    let lines: Vec<&str> = requests
        .iter()
        .map(|request| request.lines().next().unwrap_or_default())
        .collect();
    assert_eq!(
        lines,
        [
            "GET /config.json HTTP/1.1",
            "GET / HTTP/1.1",
            "GET /config.json HTTP/1.1",
            "GET / HTTP/1.1",
        ]
    );
    assert!(requests[0].contains("Host: localhost\r\n"));
}

#[cfg(unix)]
#[test]
fn unix_socket_sources_report_dial_and_status_errors() {
    let dir = TempDir::new("unixerr");
    let missing = dir.path().join("missing.sock");
    let missing_source = format!("{}:/config.json", missing.to_string_lossy());
    let error = load_source_json(&missing_source, FormatArg::Auto).expect_err("missing socket");
    let text = error.to_string();
    assert!(
        text.contains(&format!("failed to dial to {missing_source}")),
        "{text}"
    );

    let socket = dir.path().join("status.sock");
    let _server = UnixServer::start(&socket, |_, _| response_with_body(500, b"error"));
    let source = format!("{}:/config.json", socket.to_string_lossy());
    let error = load_source_json(&source, FormatArg::Auto).expect_err("HTTP 500");
    assert!(
        error
            .to_string()
            .contains("unexpected HTTP status code: 500"),
        "{error}"
    );
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn linux_abstract_unix_socket_sources_support_single_and_padded_at() {
    #[cfg(target_os = "android")]
    use std::os::android::net::SocketAddrExt;
    #[cfg(target_os = "linux")]
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixListener};

    fn run_abstract_case(name: &str, padded: bool) {
        let listener = if padded {
            let mut bytes = name.as_bytes().to_vec();
            bytes.resize(107, 0);
            let address = SocketAddr::from_abstract_name(&bytes).expect("padded abstract addr");
            UnixListener::bind_addr(&address).expect("bind padded abstract socket")
        } else {
            let address = SocketAddr::from_abstract_name(name.as_bytes()).expect("abstract addr");
            UnixListener::bind_addr(&address).expect("bind abstract socket")
        };
        listener.set_nonblocking(true).unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let thread_requests = Arc::clone(&requests);
        let thread_stop = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            let mut index = 0usize;
            while !thread_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        let reply = response_with_body(200, CONFIG_JSON.as_bytes());
                        handle_connection(
                            &mut stream,
                            index,
                            &|_, _| reply.clone(),
                            &thread_requests,
                        );
                        index += 1;
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        let server = ServerHandle::new(requests, stop, handle);
        let source = if padded {
            format!("@@{name}:/config.json")
        } else {
            format!("@{name}:/config.json")
        };
        let loaded = load_source_json(&source, FormatArg::Auto)
            .unwrap_or_else(|error| panic!("{source}: {error}"));
        assert_eq!(loaded.into_json().unwrap(), json!({"stats": {}}));
        let requests = server.requests();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].starts_with("GET /config.json HTTP/1.1\r\n"));
    }

    let id = std::process::id();
    run_abstract_case(&format!("xrustcore-config-a-{id}"), false);
    run_abstract_case(&format!("xrustcore-config-p-{id}"), true);
}
