use std::{future, time::Duration};

use bytes::Bytes;
use h2::{Reason, RecvStream, SendStream, server::SendResponse};
use http::{Method, Request, Response, StatusCode};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::timeout,
};
use xrustcore_net::Destination;
use xrustcore_proxy::{
    ProxyError,
    http::{
        HttpProxyClientConfig,
        client_h2::{Browser, Http2ProxyConnection},
    },
};

const LIMIT: Duration = Duration::from_secs(8);

type Incoming = (Request<RecvStream>, SendResponse<Bytes>);

fn server(
    socket: DuplexStream,
    builder: h2::server::Builder,
) -> (mpsc::Receiver<Incoming>, JoinHandle<()>) {
    let (send, receive) = mpsc::channel(4);
    let task = tokio::spawn(async move {
        let mut connection = builder.handshake(socket).await.unwrap();
        while let Some(Ok(request)) = connection.accept().await {
            if send.send(request).await.is_err() {
                break;
            }
        }
    });
    (receive, task)
}

async fn client(socket: DuplexStream) -> Http2ProxyConnection {
    Http2ProxyConnection::handshake(socket, Browser::Chromium, LIMIT, future::pending())
        .await
        .unwrap()
}

fn response(status: StatusCode) -> Response<()> {
    Response::builder().status(status).body(()).unwrap()
}

async fn send_body(send: &mut SendStream<Bytes>, mut data: Bytes) {
    while !data.is_empty() {
        send.reserve_capacity(data.len().min(16384));
        while send.capacity() == 0 {
            future::poll_fn(|cx| send.poll_capacity(cx))
                .await
                .unwrap()
                .unwrap();
        }
        send.send_data(data.split_to(data.len().min(send.capacity())), false)
            .unwrap();
    }
    send.send_data(Bytes::new(), true).unwrap();
}

#[tokio::test]
async fn authority_headers_early_data_flow_control_and_both_half_closes() {
    timeout(LIMIT, async {
        let (socket, peer) = tokio::io::duplex(16 * 1024);
        let mut settings = h2::server::Builder::new();
        settings.initial_window_size(1024);
        let (mut requests, server) = server(peer, settings);
        let client = client(socket).await;
        let target: Destination = "[::1]:443".parse().unwrap();
        let cfg = HttpProxyClientConfig::new()
            .with_credentials("user", "pass")
            .with_header("X-Route", "edge")
            .with_header("Host", "ignored")
            .with_header("Content-Length", "100")
            .with_header("Proxy-Connection", "ignored")
            .with_header("User-Agent", "explicit-agent");
        let open = client.connect(&cfg, &target, b"initial bytes");
        let receive_connect = async {
            let (request, mut respond) = requests.recv().await.unwrap();
            assert_eq!(request.method(), Method::CONNECT);
            assert_eq!(request.uri().authority().unwrap().as_str(), "[::1]:443");
            assert!(request.uri().path_and_query().is_none());
            assert!(request.uri().scheme().is_none());
            assert_eq!(
                request.headers()["proxy-authorization"],
                "Basic dXNlcjpwYXNz"
            );
            assert_eq!(request.headers()["x-route"], "edge");
            assert_eq!(request.headers()["user-agent"], "explicit-agent");
            for name in ["host", "content-length", "proxy-connection"] {
                assert!(!request.headers().contains_key(name));
            }
            let mut recv = request.into_body();
            let initial = recv.data().await.unwrap().unwrap();
            assert_eq!(initial, &b"initial bytes"[..]);
            recv.flow_control().release_capacity(initial.len()).unwrap();
            let send = respond
                .send_response(response(StatusCode::OK), false)
                .unwrap();
            (recv, send)
        };
        let (tunnel, (mut recv, mut send)) = tokio::join!(open, receive_connect);
        let (mut read, mut write) = tokio::io::split(tunnel.unwrap());
        let upload = vec![0x58; 128 * 1024];
        let download = Bytes::from(vec![0x93; 7 << 20]);

        let mut writer = Box::pin(async {
            write.write_all(&upload).await.unwrap();
            write.shutdown().await.unwrap();
        });
        // The small server receive window must stall a writer until the
        // server consumes DATA and releases credit.
        assert!(
            timeout(Duration::from_millis(30), &mut writer)
                .await
                .is_err()
        );
        let read_server = async {
            let mut received = Vec::new();
            while let Some(chunk) = recv.data().await {
                let chunk = chunk.unwrap();
                received.extend_from_slice(&chunk);
                recv.flow_control().release_capacity(chunk.len()).unwrap();
            }
            assert_eq!(received, upload);
        };
        let read_client = async {
            let mut received = Vec::new();
            read.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, download);
        };
        tokio::join!(
            writer,
            read_server,
            read_client,
            send_body(&mut send, download.clone())
        );
        drop((read, write, recv, send, client));
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rejected_cancelled_and_closed_tunnels_leave_connection_reusable() {
    timeout(LIMIT, async {
        let (socket, peer) = tokio::io::duplex(4096);
        let mut settings = h2::server::Builder::new();
        settings.max_concurrent_streams(1);
        let (mut requests, server) = server(peer, settings);
        let (close, closed) = oneshot::channel();
        let client = Http2ProxyConnection::handshake(socket, Browser::Chromium, LIMIT, async {
            let _ = closed.await;
        })
        .await
        .unwrap();
        let target: Destination = "target.test:443".parse().unwrap();
        let cfg = HttpProxyClientConfig::new();
        let payload = vec![0x10; 128 * 1024];
        let (rejection, mut rejected) =
            tokio::join!(client.connect(&cfg, &target, &payload), async {
                let (request, mut respond) = requests.recv().await.unwrap();
                assert_eq!(request.headers()["user-agent"], "Go-http-client/2.0");
                respond
                    .send_response(response(StatusCode::PROXY_AUTHENTICATION_REQUIRED), false)
                    .unwrap()
            });
        assert!(matches!(rejection, Err(ProxyError::HttpProxy(error)) if error.status() == 407));
        assert_eq!(
            future::poll_fn(|cx| rejected.poll_reset(cx)).await.unwrap(),
            Reason::CANCEL
        );

        let mut pending = Box::pin(client.connect(&cfg, &target, b""));
        let (_, mut respond) = tokio::select! {
            _ = &mut pending => panic!("CONNECT completed without a response"),
            request = requests.recv() => request.unwrap(),
        };
        drop(pending);
        assert_eq!(
            future::poll_fn(|cx| respond.poll_reset(cx)).await.unwrap(),
            Reason::CANCEL
        );

        let (tunnel, (mut recv, mut send)) =
            tokio::join!(client.connect(&cfg, &target, b""), async {
                let (request, mut respond) = requests.recv().await.unwrap();
                let send = respond
                    .send_response(response(StatusCode::OK), false)
                    .unwrap();
                (request.into_body(), send)
            });
        let mut tunnel = tunnel.unwrap();
        assert!(!client.accepts_requests());
        tunnel.write_all(b"before drop").await.unwrap();
        assert_eq!(recv.data().await.unwrap().unwrap(), &b"before drop"[..]);
        drop(tunnel);
        assert_eq!(
            future::poll_fn(|cx| send.poll_reset(cx)).await.unwrap(),
            Reason::CANCEL
        );
        assert!(client.accepts_requests());

        let (tunnel, _open) = tokio::join!(client.connect(&cfg, &target, b""), async {
            let (request, mut respond) = requests.recv().await.unwrap();
            let send = respond
                .send_response(response(StatusCode::OK), false)
                .unwrap();
            (request, send)
        });
        let mut tunnel = tunnel.unwrap();
        close.send(()).unwrap();
        assert!(tunnel.read_u8().await.is_err());
        server.await.unwrap();
        assert!(!client.accepts_requests());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn response_eof_leaves_the_request_body_open() {
    timeout(LIMIT, async {
        let (socket, peer) = tokio::io::duplex(4096);
        let (mut requests, server) = server(peer, h2::server::Builder::new());
        let client = client(socket).await;
        let target: Destination = "target.test:443".parse().unwrap();
        let cfg = HttpProxyClientConfig::new();
        let (tunnel, mut request) = tokio::join!(client.connect(&cfg, &target, b""), async {
            let (request, mut respond) = requests.recv().await.unwrap();
            respond
                .send_response(response(StatusCode::OK), true)
                .unwrap();
            request.into_body()
        });
        let mut tunnel = tunnel.unwrap();
        assert_eq!(tunnel.read(&mut [0]).await.unwrap(), 0);
        tunnel
            .write_all(b"upload after response EOF")
            .await
            .unwrap();
        tunnel.shutdown().await.unwrap();
        assert_eq!(
            request.data().await.unwrap().unwrap(),
            &b"upload after response EOF"[..]
        );
        while let Some(chunk) = request.data().await {
            assert!(chunk.unwrap().is_empty());
        }
        drop((request, tunnel, client));
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn malformed_settings_and_disconnect_fail_the_connect() {
    timeout(LIMIT, async {
        for malformed in [true, false] {
            let (socket, mut peer) = tokio::io::duplex(4096);
            let client = client(socket).await;
            let cfg = HttpProxyClientConfig::new();
            let target: Destination = "example.test:443".parse().unwrap();
            let (result, ()) = tokio::join!(client.connect(&cfg, &target, b""), async {
                let mut preface = [0; 24];
                peer.read_exact(&mut preface).await.unwrap();
                assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
                if malformed {
                    // SETTINGS_INITIAL_WINDOW_SIZE exceeds the 31-bit limit.
                    peer.write_all(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0x80, 0, 0, 0])
                        .await
                        .unwrap();
                    while peer.read_u8().await.is_ok() {}
                }
                drop(peer);
            });
            assert!(matches!(result, Err(ProxyError::Http2(_))));
        }
    })
    .await
    .unwrap();
}
