use std::{
    convert::Infallible,
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
};

use bytes::Bytes;
use xrustcore_proto::xray::{
    common::net::{IpOrDomain, ip_or_domain::Address},
    transport::internet::StreamConfig,
};

use super::*;

fn nested_download(addr: SocketAddr, settings: Config, tls: Option<TypedMessage>) -> StreamConfig {
    StreamConfig {
        protocol_name: "splithttp".into(),
        address: Some(IpOrDomain {
            address: Some(Address::Ip(vec![127, 0, 0, 1])),
        }),
        port: addr.port().into(),
        transport_settings: vec![TransportConfig {
            protocol_name: "xhttp".into(),
            settings: Some(TypedMessage::pack(&settings)),
        }],
        security_type: tls.as_ref().map(|t| t.r#type.clone()).unwrap_or_default(),
        security_settings: tls.into_iter().collect(),
        ..Default::default()
    }
}

#[test]
fn new_h2_params_fields_validate_for_all_modes_downloads_and_ignore_h3() {
    let all = br#"{
        "maxEncoderHeaderTableSize": 8192,
        "writeByteTimeout": 5000000,
        "permitProhibitedCipherSuites": true,
        "strictMaxConcurrentRequests": true
    }"#
    .to_vec();
    for mode in ["stream-one", "stream-up", "packet-up", "auto"] {
        let cfg = Config {
            h2_params: all.clone(),
            ..config(mode)
        };
        assert!(memory(cfg).validate_xhttp_settings().is_ok(), "{mode}");
    }
    let endpoint = "127.0.0.1:443".parse::<SocketAddr>().unwrap();
    let download = Config {
        h2_params: all.clone(),
        ..config("stream-one")
    };
    let upload = Config {
        h2_params: all,
        download_settings: Some(nested_download(endpoint, download, None)),
        ..config("stream-up")
    };
    assert!(memory(upload).validate_xhttp_settings().is_ok());

    // Go's dialer only calls parseH2Params for HTTP/1.1, HTTP/2 and auto;
    // the HTTP/3 branch skips parsing completely.
    let (server, client) = pair(
        Config {
            h2_params: b"bad".to_vec(),
            ..config("stream-one")
        },
        "h3",
    );
    assert!(server.validate_xhttp_settings().is_ok());
    assert!(client.validate_xhttp_settings().is_ok());
}

#[tokio::test]
async fn h2_new_params_roundtrip_and_report_negotiated_cipher_suite() {
    timeout(LIMIT, async {
        let cfg = Config {
            h2_params: br#"{
                "maxEncoderHeaderTableSize": 8192,
                "writeByteTimeout": 200000000,
                "permitProhibitedCipherSuites": true,
                "strictMaxConcurrentRequests": true
            }"#
            .to_vec(),
            ..config("stream-one")
        };
        let (server, client) = pair(cfg, "h2");
        let mut listener = listen(server).await;
        let addr = tcp(listener.local_addr());
        let registry = TransportRegistry::new();
        let client_stream = registry.dial(dial(addr, client)).await.unwrap();
        let server_stream = listener.accept().await.unwrap();
        let cipher = client_stream.tls_info().unwrap().cipher_suite;
        assert!(cipher.is_some());
        assert_eq!(server_stream.tls_info().unwrap().cipher_suite, cipher);
        echo(client_stream, server_stream, 1_007, false).await;
        listener.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn strict_max_concurrent_requests_blocks_instead_of_dialing() {
    timeout(LIMIT, async {
        for strict in [false, true] {
            let server_cfg = Config {
                h2_params: br#"{"maxConcurrentStreams":1}"#.to_vec(),
                ..config("stream-one")
            };
            let client_cfg = Config {
                h2_params: format!(r#"{{"strictMaxConcurrentRequests":{strict}}}"#).into_bytes(),
                xmux: Some(XmuxConfig {
                    max_connections: fixed(1),
                    ..Default::default()
                }),
                ..config("stream-one")
            };
            let (server, base) = pair(server_cfg, "h2");
            let mut client = memory(client_cfg);
            client.security_type = base.security_type;
            client.security_settings = base.security_settings.clone();
            let client = Arc::new(client);
            let mut listener = listen(server).await;
            let addr = tcp(listener.local_addr());
            let registry = TransportRegistry::new();
            let first = registry.dial(dial(addr, client.clone())).await.unwrap();
            let first_local = tcp(&first.local_addr().unwrap().unwrap());
            let first_server = listener.accept().await.unwrap();
            let second = tokio::spawn(async move { registry.dial(dial(addr, client)).await });
            tokio::time::sleep(Duration::from_millis(150)).await;
            assert_eq!(second.is_finished(), !strict, "strict={strict}");
            if strict {
                drop(first);
                drop(first_server);
                let second = timeout(LIMIT, second).await.unwrap().unwrap().unwrap();
                assert_eq!(
                    tcp(&second.local_addr().unwrap().unwrap()),
                    first_local,
                    "strict request should reuse the existing H2 connection"
                );
                let second_server = listener.accept().await.unwrap();
                echo(second, second_server, 1_001, false).await;
            } else {
                let second = timeout(LIMIT, second).await.unwrap().unwrap().unwrap();
                assert_ne!(
                    tcp(&second.local_addr().unwrap().unwrap()),
                    first_local,
                    "non-strict request should open another TCP connection"
                );
                let second_server = listener.accept().await.unwrap();
                drop(second);
                drop(second_server);
                drop(first);
                drop(first_server);
            }
            listener.close().await;
        }
    })
    .await
    .unwrap();
}

struct Pausable<F> {
    inner: Pin<Box<F>>,
    paused: Arc<AtomicBool>,
}

impl<F: Future> Future for Pausable<F> {
    type Output = F::Output;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        if self.paused.load(Ordering::SeqCst) {
            Poll::Pending
        } else {
            self.inner.as_mut().poll(cx)
        }
    }
}

#[tokio::test]
async fn server_write_byte_timeout_closes_stalled_h2_connection() {
    timeout(LIMIT, async {
        let cfg = Config {
            h2_params: br#"{"writeByteTimeout":100000000}"#.to_vec(),
            ..config("stream-one")
        };
        let mut listener = listen(memory(cfg)).await;
        let addr = tcp(listener.local_addr());

        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(64 * 1024).unwrap();
        let tcp = socket.connect(addr).await.unwrap();
        let (send, connection): (h2::client::SendRequest<Bytes>, _) = h2::client::Builder::new()
            .initial_window_size(16 * 1024 * 1024)
            .initial_connection_window_size(16 * 1024 * 1024)
            .handshake(tcp)
            .await
            .unwrap();
        let paused = Arc::new(AtomicBool::new(false));
        let driver = tokio::spawn(Pausable {
            inner: Box::pin(connection),
            paused: paused.clone(),
        });
        let mut send = send.ready().await.unwrap();
        let request = http::Request::builder()
            .method("POST")
            .uri("http://edge.test/tunnel/")
            .header("referer", "http://edge.test/tunnel/?x_padding=XXXXX")
            .body(())
            .unwrap();
        let (_response, _send_stream) = send.send_request(request, true).unwrap();
        let mut server_stream = timeout(LIMIT, listener.accept()).await.unwrap().unwrap();

        // Stop draining the client TCP socket, then make the server stream
        // write more than the socket buffers can hold.
        paused.store(true, Ordering::SeqCst);
        tokio::task::yield_now().await;
        let writer = tokio::spawn(async move {
            let chunk = vec![0x5a; 64 * 1024];
            let mut sent = 0usize;
            while sent < 16 * 1024 * 1024 {
                server_stream.write_all(&chunk).await?;
                sent += chunk.len();
            }
            Ok::<_, std::io::Error>(sent)
        });
        let result = timeout(Duration::from_secs(5), writer)
            .await
            .expect("server stream write did not time out")
            .unwrap();
        assert!(result.is_err(), "write unexpectedly completed: {result:?}");
        paused.store(false, Ordering::SeqCst);
        driver.abort();
        listener.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn server_decoder_header_table_reaches_cleartext_h2c_settings() {
    let cfg = Config {
        h2_params: br#"{"maxDecoderHeaderTableSize":2048}"#.to_vec(),
        ..config("stream-one")
    };
    let listener = listen(memory(cfg)).await;
    let addr = tcp(listener.local_addr());
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .unwrap();
    tcp.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap();
    let mut head = [0u8; 9];
    tcp.read_exact(&mut head).await.unwrap();
    assert_eq!(head[3], 4, "expected SETTINGS frame");
    let size = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
    let mut payload = vec![0u8; size];
    tcp.read_exact(&mut payload).await.unwrap();
    let settings: std::collections::HashMap<u16, u32> = payload
        .as_chunks::<6>()
        .0
        .iter()
        .map(|p| {
            (
                u16::from_be_bytes([p[0], p[1]]),
                u32::from_be_bytes(p[2..].try_into().unwrap()),
            )
        })
        .collect();
    assert_eq!(settings.get(&1), Some(&2048));
    drop(tcp);
    listener.close().await;
}

struct PausableRead {
    inner: tokio_rustls::server::TlsStream<TcpStream>,
    paused: Arc<AtomicBool>,
}

impl tokio::io::AsyncRead for PausableRead {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.paused.load(Ordering::SeqCst) {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for PausableRead {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[allow(deprecated)]
#[tokio::test]
async fn client_write_byte_timeout_closes_stalled_h2_connection() {
    timeout(LIMIT, async {
        let cert = generate_simple_self_signed(vec!["loop.test".into()]).unwrap();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
        );
        let mut server_tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key)
        .unwrap();
        server_tls.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls));
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp_listener.local_addr().unwrap();

        let paused = Arc::new(AtomicBool::new(false));
        let server_paused = paused.clone();
        let server = tokio::spawn(async move {
            let (tcp, _) = tcp_listener.accept().await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            let io = PausableRead {
                inner: tls,
                paused: server_paused,
            };
            let service = hyper::service::service_fn(
                move |_req: http::Request<hyper::body::Incoming>| async move {
                    let body = http_body_util::StreamBody::new(futures_util::stream::pending::<
                        Result<hyper::body::Frame<Bytes>, Infallible>,
                    >());
                    Ok::<_, Infallible>(http::Response::new(body))
                },
            );
            let mut builder =
                hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new());
            builder
                .initial_stream_window_size(16 * 1024 * 1024u32)
                .initial_connection_window_size(16 * 1024 * 1024u32);
            let connection = builder.serve_connection(hyper_util::rt::TokioIo::new(io), service);
            let _ = connection.await;
        });

        let mut client = memory(Config {
            h2_params: br#"{"writeByteTimeout":100000000}"#.to_vec(),
            ..config("stream-one")
        });
        client.security_type = SecurityType::Tls;
        client.security_settings = Some(TypedMessage::pack(&tls::Config {
            server_name: "loop.test".into(),
            disable_system_root: true,
            next_protocol: vec!["h2".into()],
            certificate: vec![tls::Certificate {
                certificate: cert.cert.der().to_vec(),
                usage: tls::certificate::Usage::AuthorityVerify.into(),
                ..Default::default()
            }],
            ..Default::default()
        }));
        let registry = TransportRegistry::new();
        let stream = registry.dial(dial(addr, Arc::new(client))).await.unwrap();

        // Stop reading encrypted client records, then write more than the
        // socket buffers can absorb. The write timeout must close the H2
        // connection and fail the stream.
        paused.store(true, Ordering::SeqCst);
        let chunk = vec![0x5a; 64 * 1024];
        let writer = tokio::spawn(async move {
            let mut stream = stream;
            let mut sent = 0usize;
            while sent < 16 * 1024 * 1024 {
                stream.write_all(&chunk).await?;
                sent += chunk.len();
            }
            Ok::<_, std::io::Error>(sent)
        });
        let result = timeout(Duration::from_secs(5), writer)
            .await
            .expect("client write did not fail after timeout")
            .unwrap();
        assert!(result.is_err(), "write unexpectedly completed: {result:?}");
        server.abort();
    })
    .await
    .unwrap();
}
