use std::{
    collections::BTreeMap,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
};

use bytes::{BufMut, Bytes, BytesMut};
use http::{Method, Request, Response, StatusCode};
use serde_json::json;
use tokio::task::JoinSet;
use xrustcore_proto::xray::transport::internet::{
    splithttp::{RangeConfig, XmuxConfig},
    tls,
};

use super::*;

struct StorageProxy {
    server: std::net::SocketAddr,
    dials: AtomicUsize,
}

struct Connected(tokio::net::UdpSocket);

#[xrustcore_core::async_trait]
impl crate::ProxyDatagram for Connected {
    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        self.0.send(packet).await.map(|_| ())
    }

    async fn recv(&self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.recv(buffer).await
    }
}

#[xrustcore_core::async_trait]
impl crate::DialerProxy for StorageProxy {
    async fn dial_proxy(
        &self,
        _: &str,
        _: xrustcore_net::Destination,
        _: CancellationToken,
    ) -> Result<BoxStream, TransportError> {
        panic!("unexpected TCP dial")
    }

    async fn dial_proxy_udp(
        &self,
        tag: &str,
        dest: xrustcore_net::Destination,
        _: CancellationToken,
    ) -> Result<Box<dyn crate::ProxyDatagram>, TransportError> {
        assert_eq!(tag, "storage");
        assert_eq!(dest.to_string(), format!("udp:{}", self.server));
        self.dials.fetch_add(1, Relaxed);
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        socket.connect(self.server).await?;
        Ok(Box::new(Connected(socket)))
    }
}

#[derive(Default)]
struct Objects {
    keys: BTreeMap<String, Bytes>,
    puts: usize,
    retry: bool,
}

fn request(store: &mut Objects, req: Request<Bytes>) -> Response<Bytes> {
    assert_eq!(req.uri().host(), Some("storage.test"));
    let path = req.uri().path();
    let (status, data) = if let Some(key) = path.strip_prefix("/objects/") {
        match *req.method() {
            Method::PUT if !store.retry => {
                store.retry = true;
                (StatusCode::TOO_MANY_REQUESTS, Bytes::new())
            }
            Method::PUT => {
                store.puts += 1;
                store.keys.insert(key.to_owned(), req.into_body());
                (StatusCode::CREATED, Bytes::new())
            }
            Method::GET => store
                .keys
                .get(key)
                .map_or((StatusCode::NOT_FOUND, Bytes::new()), |data| {
                    (StatusCode::OK, data.clone())
                }),
            Method::DELETE => {
                store.keys.remove(key);
                (StatusCode::NO_CONTENT, Bytes::new())
            }
            _ => unreachable!(),
        }
    } else {
        let prefix = path.strip_prefix("/list/").unwrap();
        let list = store
            .keys
            .keys()
            .filter(|key| key.starts_with(prefix))
            .map(|name| json!({"key":name}))
            .collect::<Vec<_>>();
        (StatusCode::OK, Bytes::from(json!(list).to_string()))
    };
    Response::builder().status(status).body(data).unwrap()
}

async fn serve(
    endpoint: &quinn::Endpoint,
    store: Arc<Mutex<Objects>>,
    connected: &AtomicUsize,
    disconnected: &AtomicUsize,
) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                result.unwrap();
                disconnected.fetch_add(1, Relaxed);
            }
            incoming = endpoint.accept() => match incoming {
                Some(incoming) => {
                    connected.fetch_add(1, Relaxed);
                    let store = store.clone();
                    connections.spawn(async move {
                        let conn = incoming.await.unwrap();
                        let data = conn.handshake_data().unwrap()
                            .downcast::<quinn::crypto::rustls::HandshakeData>().unwrap();
                        assert_eq!(data.server_name.as_deref(), Some("storage.test"));
                        serve_connection(conn, store).await;
                    });
                }
                None => break,
            }
        }
    }
    while let Some(result) = connections.join_next().await {
        result.unwrap();
    }
}

async fn serve_connection(conn: quinn::Connection, store: Arc<Mutex<Objects>>) {
    let Ok(mut server) =
        ::h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn)).await
    else {
        return;
    };
    let mut requests = JoinSet::new();
    loop {
        tokio::select! {
            result = server.accept() => match result {
                Ok(Some(resolver)) => {
                    let store = store.clone();
                    requests.spawn(async move {
                        let (req, mut stream) = resolver.resolve_request().await?;
                        let (parts, ()) = req.into_parts();
                        let mut body = BytesMut::new();
                        while let Some(chunk) = stream.recv_data().await? {
                            body.put(chunk);
                        }
                        let (parts, data) = request(&mut store.lock().unwrap(),
                            Request::from_parts(parts, body.freeze())).into_parts();
                        stream.send_response(Response::from_parts(parts, ())).await?;
                        if !data.is_empty() {
                            stream.send_data(data).await?;
                        }
                        stream.finish().await
                    });
                }
                _ => break,
            },
            Some(result) = requests.join_next(), if !requests.is_empty() => {
                let _ = result.unwrap();
            }
        }
    }
    while let Some(result) = requests.join_next().await {
        let _ = result.unwrap();
    }
}

#[tokio::test]
async fn parallel_template_wal_over_h3_rotates_and_releases_leases() {
    timeout(Duration::from_secs(30), async {
        let pair = rcgen::generate_simple_self_signed(vec!["storage.test".into()]).unwrap();
        let server = crate::tls::h3_server(tls::Config {
            next_protocol: vec!["h3".into()],
            certificate: vec![tls::Certificate {
                certificate: pair.cert.pem().into_bytes(),
                key: pair.signing_key.serialize_pem().into_bytes(),
                ..Default::default()
            }],
            ..Default::default()
        }, false).unwrap();
        let quic = quinn::crypto::rustls::QuicServerConfig::try_from(server).unwrap();
        let endpoint = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(quic)),
            "127.0.0.1:0".parse().unwrap(),
        ).unwrap();
        let mut c = memory(Config {
            service: "template".into(),
            remote_folder: "test".into(),
            segment_bytes: 128 << 10,
            poll_interval_ms: 10,
            max_poll_interval_ms: 40,
            concurrency: 4,
            session_ttl_seconds: 1,
            template: json!({
                "flatten":true, "retry":{"status":[429]},
                "put":{"method":"PUT","url":"https://storage.test/objects/{name}"},
                "get":{"url":"https://storage.test/objects/{name}"},
                "delete":{"method":"DELETE","url":"https://storage.test/objects/{name}"},
                "list":{"url":"https://storage.test/list/{prefix}","namesRegex":r#""key":"([^"]+)""#}
            }).to_string(),
            xmux: Some(XmuxConfig {
                max_connections: Some(RangeConfig { from: 2, to: 2 }),
                h_max_request_times: Some(RangeConfig { from: 96, to: 96 }),
                ..Default::default()
            }),
            ..Default::default()
        });
        let addr = endpoint.local_addr().unwrap();
        c.address = Some(addr.ip().into());
        c.port = xrustcore_net::Port::new(addr.port());
        c.security_type = SecurityType::Tls;
        c.security_settings = Some(TypedMessage::pack(&tls::Config {
            disable_system_root: true,
            next_protocol: vec!["h3".into()],
            certificate: vec![tls::Certificate {
                certificate: pair.cert.der().to_vec(),
                usage: tls::certificate::Usage::AuthorityVerify.into(),
                ..Default::default()
            }],
            ..Default::default()
        }));
        let c = Arc::new(c);
        let store = Arc::new(Mutex::new(Objects::default()));
        let connected = AtomicUsize::new(0);
        let disconnected = AtomicUsize::new(0);
        let run = async {
            let registry = TransportRegistry::new();
            let mut listener = registry.listen(bind(&c)).await.unwrap();
            let proxy = Arc::new(StorageProxy { server: addr, dials: AtomicUsize::new(0) });
            let clients = futures_util::future::join_all((0..4).map(|i| {
                let mut ctx = dial(&c);
                if i == 0 {
                    ctx.dialer_proxy = Some("storage".into());
                    ctx.proxy_dialer = Some(proxy.clone());
                }
                registry.dial(ctx)
            })).await;
            assert!(proxy.dials.load(Relaxed) > 0);
            let mut exchanges = JoinSet::new();
            for client in clients {
                let server = listener.accept().await.unwrap();
                exchanges.spawn(echo(client.unwrap(), server, (1 << 20) + 71));
            }
            while let Some(result) = exchanges.join_next().await {
                result.unwrap();
            }
            loop {
                let empty = {
                    let state = store.lock().unwrap();
                    assert!(state.retry && state.puts >= 128);
                    state.keys.is_empty()
                };
                if empty {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            listener.close().await;
            // Both the active owner and retired XMUX leases must close
            // their QUIC drivers without the server initiating shutdown.
            while disconnected.load(Relaxed) < connected.load(Relaxed) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            endpoint.close(0u32.into(), b"done");
        };
        tokio::join!(serve(&endpoint, store.clone(), &connected, &disconnected), run);
        let opened = connected.load(Relaxed);
        assert!((3..64).contains(&opened), "unexpected QUIC connection count: {opened}");
        endpoint.wait_idle().await;
    }).await.unwrap();
}
