//! Drive the same JSON, inbound TLS client and observing origin through
//! the Rust runtime and (optionally) the Go reference binary.
use super::*;
use std::{process::Stdio, time::Duration};
use tokio::process::{Child, Command};
use xrustcore_transport::Listener;

const INNER: &str = "deep.sub.runtime.test";

enum Proxy {
    Rust(Runtime),
    Go(Child, tempfile::NamedTempFile),
}

impl Proxy {
    async fn start(mut value: Value, go: bool) -> (Self, SocketAddr) {
        if !go {
            let runtime = Runtime::from_config_value(&ConfigValue::Json(value)).unwrap();
            runtime.start().await.unwrap();
            let addr = runtime.local_addrs()[0].addr;
            return (Self::Rust(runtime), addr);
        }
        let endpoint = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        value["inbounds"][0]["port"] = json!(endpoint.port());
        value["log"] = json!({"loglevel":"debug"});
        let log = tempfile::NamedTempFile::new().unwrap();
        let mut child = Command::new(std::env::var_os("XRUSTCORE_GO_XRAY").unwrap())
            .args(["run", "-c", "stdin:"])
            .kill_on_drop(true)
            .stdin(Stdio::piped())
            .stdout(log.as_file().try_clone().unwrap())
            .stderr(log.as_file().try_clone().unwrap())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(value.to_string().as_bytes())
            .await
            .unwrap();
        while TcpStream::connect(endpoint).await.is_err() {
            assert!(
                child.try_wait().unwrap().is_none(),
                "{}",
                std::fs::read_to_string(log.path()).unwrap()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        (Self::Go(child, log), endpoint)
    }

    async fn stop(self, expected: Option<&str>) {
        match self {
            Self::Rust(runtime) => runtime.shutdown().await.unwrap(),
            Self::Go(mut child, log) => {
                if let Some(expected) = expected {
                    // Closing the inbound can precede Xray's asynchronous
                    // dispatcher log. Observe the diagnostic before killing it.
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                    loop {
                        let text = std::fs::read_to_string(log.path()).unwrap();
                        if text.contains(expected) {
                            break;
                        }
                        assert!(
                            tokio::time::Instant::now() < deadline
                                && child.try_wait().unwrap().is_none(),
                            "missing {expected}: {text}"
                        );
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
                child.kill().await.unwrap();
            }
        }
    }
}

async fn origin(
    key: &CertifiedKey<rcgen::KeyPair>,
    version: &str,
    alpn: &[&str],
) -> (Box<dyn Listener>, SocketAddr) {
    let listener = TransportRegistry::new()
        .listen(ListenContext::new(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(memory(&tls::Config {
                min_version: version.into(),
                max_version: version.into(),
                next_protocol: alpn.iter().map(|s| s.to_string()).collect(),
                certificate: vec![tls::Certificate {
                    certificate: key.cert.pem().into_bytes(),
                    key: key.signing_key.serialize_pem().into_bytes(),
                    ..Default::default()
                }],
                ..Default::default()
            })),
            CancellationToken::new(),
        ))
        .await
        .unwrap();
    let addr = match listener.local_addr() {
        StreamAddr::Ip(addr) => *addr,
        #[cfg(unix)]
        StreamAddr::Unix(_) => unreachable!(),
    };
    (listener, addr)
}

fn freedom(addr: SocketAddr, key: &CertifiedKey<rcgen::KeyPair>) -> Value {
    json!({
        "protocol":"freedom", "tag":"secure-out",
        "settings":{"redirect": addr.to_string(), "firewall":[{"action":"allow"}]},
        "streamSettings":{"network":"raw", "security":"tls","tlsSettings":{
            "serverName":"fromMitm","verifyPeerCertByName":"wrong.test,fromMitm","alpn":["fromMitm"],
            "fingerprint":"chrome", "disableSystemRoot":true,
            "certificates":[{"usage":"verify","certificate":pem_lines(&key.cert.pem())}]
        }}
    })
}

#[derive(Clone, Copy, Debug)]
enum Case {
    H2,
    Http11,
    Browser11,
    WrongName,
    WrongAlpn,
}

async fn redirect(go: bool, case: Case) {
    let (version, alpn) = match case {
        Case::Http11 => ("1.2", "http/1.1"),
        Case::Browser11 => ("1.3", "http/1.1"),
        _ => ("1.3", "h2"),
    };
    let inbound = generate_simple_self_signed(vec![INNER.into()]).unwrap();
    let key = if matches!(case, Case::WrongName) {
        generate_simple_self_signed(vec!["unrelated.test".into()]).unwrap()
    } else if matches!(case, Case::Browser11) {
        generate_simple_self_signed(vec![INNER.into()]).unwrap()
    } else {
        identity() // runtime.test: only a parent suffix of the inbound SNI
    };
    let protocols = if matches!(case, Case::WrongAlpn) {
        &["http/1.1"][..]
    } else {
        &["h2", "http/1.1"]
    };
    let (mut listener, addr) = origin(&key, version, protocols).await;
    let mut value = config("dokodemo-door", inline_tls(&inbound));
    value["inbounds"][0]["streamSettings"]["tlsSettings"]["alpn"] = json!([alpn]);
    value["inbounds"][0]["settings"] =
        json!({"network":"tcp", "followRedirect":true, "port":addr.port()});
    value["outbounds"][0] = freedom(addr, &key);
    let tls = &mut value["outbounds"][0]["streamSettings"]["tlsSettings"];
    if matches!(case, Case::Http11) {
        tls["minVersion"] = json!(version);
        tls["maxVersion"] = json!(version);
    }
    let (proxy, endpoint) = Proxy::start(value, go).await;
    let mut config = client(&inbound);
    config.server_name = INNER.into();
    config.next_protocol = vec![alpn.into()];
    config.min_version = version.into();
    config.max_version = version.into();
    let mut stream = dial(endpoint, Arc::new(memory(&config))).await.unwrap();
    stream.write_all(b"ping").await.unwrap();
    stream.flush().await.unwrap();
    let error = match case {
        Case::WrongName => Some(
            "MITM freedom RAW TLS: failed to verify Domain Fronting certificate from deep.sub.runtime.test",
        ),
        Case::WrongAlpn => Some(
            "MITM freedom RAW TLS: unexpected Negotiated Protocol (http/1.1) with deep.sub.runtime.test",
        ),
        _ => None,
    };
    if error.is_some() {
        let mut attempted = false;
        loop {
            tokio::select! {
                result = listener.accept() => {
                    attempted = true;
                    if let Ok(mut peer) = result {
                        assert!(peer.read_u8().await.is_err(), "unexpected payload");
                    }
                }
                // The runtime can close the inbound before the origin task
                // observes the alert. Require at least one actual attempt.
                result = stream.read_u8(), if attempted => {
                    assert!(result.is_err(), "expected rejection: {case:?}");
                    break;
                }
            }
        }
    } else {
        let mut peer = listener.accept().await.unwrap();
        let info = peer.tls_info().unwrap();
        assert_eq!(info.server_name, Some(INNER));
        assert_eq!(info.alpn, Some(alpn.as_bytes()));
        assert_eq!(info.version, stream.tls_info().unwrap().version);
        let mut data = [0; 4];
        peer.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"ping");
        peer.write_all(b"pong").await.unwrap();
        peer.flush().await.unwrap();
        stream.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"pong");
    }
    proxy.stop(error).await;
}

async fn matrix(go: bool) {
    for case in [
        Case::H2,
        Case::Http11,
        Case::Browser11,
        Case::WrongName,
        Case::WrongAlpn,
    ] {
        timeout(Duration::from_secs(12), redirect(go, case))
            .await
            .unwrap_or_else(|_| panic!("timeout: go={go}, case={case:?}"));
    }
}

#[tokio::test]
async fn dokodemo_mitm_matrix() {
    matrix(false).await;
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn go_dokodemo_mitm_matrix() {
    matrix(true).await;
}

async fn routed_doh(go: bool) {
    use http_body_util::{BodyExt, Full};
    use hyper::{body::Bytes, service::service_fn};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use xrustcore_dns::wire::{Message, Record, RecordClass, RecordData};

    let key = identity();
    let (mut listener, addr) = origin(&key, "1.3", &["h2"]).await;
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = echo.local_addr().unwrap().port();
    let value = json!({
        "inbounds":[{"listen":"127.0.0.1","port":0,"protocol":"http","tag":"in"}],
        "dns":{"tag":"dns","queryStrategy":"UseIPv4","servers":[format!("h2c://{INNER}/dns-query")]},
        "routing":{"rules":[{"inboundTag":["dns"],"outboundTag":"secure-out"}]},
        "outbounds":[
            {"tag":"direct","protocol":"freedom","settings":{"domainStrategy":"ForceIPv4","firewall":[{"action":"allow"}]}},
            freedom(addr, &key)
        ]
    });
    let (proxy, endpoint) = Proxy::start(value, go).await;
    let mut stream = TcpStream::connect(endpoint).await.unwrap();
    stream
        .write_all(
            format!("CONNECT query.test:{port} HTTP/1.1\r\nHost: query.test:{port}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let tls = listener.accept().await.unwrap();
    let info = tls.tls_info().unwrap();
    assert_eq!(info.server_name, Some(INNER));
    assert_eq!(info.alpn, Some(&b"h2"[..]));
    let service = service_fn(|request: hyper::Request<hyper::body::Incoming>| async {
        assert_eq!(request.uri().path(), "/dns-query");
        let body = request.into_body().collect().await.unwrap().to_bytes();
        let mut query = Message::parse(&body).unwrap();
        assert_eq!(query.questions[0].name.as_str(), "query.test.");
        query.header.flags |= 0x8000;
        query.additionals.clear();
        query.answers.push(Record {
            name: query.questions[0].name.clone(),
            class: RecordClass::IN,
            ttl: 60,
            data: RecordData::A(std::net::Ipv4Addr::LOCALHOST),
        });
        Ok::<_, std::convert::Infallible>(
            hyper::Response::builder()
                .header("content-type", "application/dns-message")
                .body(Full::new(Bytes::from(query.to_bytes().unwrap())))
                .unwrap(),
        )
    });
    let builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
    tokio::select! {
        result = builder.serve_connection(TokioIo::new(tls), service) => panic!("DoH closed: {result:?}"),
        result = echo.accept() => { result.unwrap(); }
    }
    proxy.stop(None).await;
}

#[tokio::test]
async fn doh_h2c_sets_mitm_name_and_requires_h2() {
    timeout(LIMIT, routed_doh(false)).await.unwrap();
}

#[tokio::test]
#[ignore = "requires XRUSTCORE_GO_XRAY=/path/to/xray"]
async fn go_doh_h2c_sets_mitm_name_and_requires_h2() {
    timeout(LIMIT, routed_doh(true)).await.unwrap();
}
