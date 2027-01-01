//! Real HTTP and TLS on local Unix sockets. No resolver, remote host or
//! pre-generated private key. The test dialer models the post-PKIX boundary,
//! not the outgoing uTLS fingerprint.

use std::{
    fs, io,
    os::unix::fs::symlink,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    time::Duration,
};

use bytes::Bytes;
use data_encoding::HEXLOWER;
use http::{Request, Response};
use rcgen::generate_simple_self_signed;
use rustls::{
    ClientConfig, RootCertStore,
    client::Resumption,
    version::{TLS12, TLS13},
};
use rustls_pki_types::ServerName;
use tempfile::tempdir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    net::{UnixListener, UnixStream},
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};
use xrustcore_core::async_trait;
use xrustcore_proto::xray::transport::internet::{SocketConfig, tls};

use super::{CancellationToken, Config, client, config, memory, route, tunnel};
use crate::{
    BoxStream, ListenContext, Listener, StreamAddr, TransportError, TransportRegistry,
    chimera::{
        ClientPlan, Handshake, HttpClient, Purpose, VerifiedDial, companion,
        h2::{PREFACE, tests::packet},
        traffic::Control,
    },
    tls::TlsVersion,
};

const LIMIT: Duration = Duration::from_secs(10);

mod bench;

async fn listen(dir: &Path, cfg: Config, tls: Option<tls::Config>) -> Box<dyn Listener> {
    let dest = format!("unix:{}", dir.join("relay.sock").display())
        .parse()
        .unwrap();
    let mut m = memory(cfg, tls);
    m.sockopt = Some(SocketConfig {
        trusted_x_forwarded_for: vec!["x-trust".into()],
        ..Default::default()
    });
    TransportRegistry::new()
        .listen(ListenContext::new(
            dest,
            Arc::new(m),
            CancellationToken::new(),
        ))
        .await
        .unwrap()
}

async fn get(dir: &Path, method: &str, path: &str, headers: &str) -> (String, Vec<u8>) {
    let mut sock = UnixStream::connect(dir.join("relay.sock")).await.unwrap();
    let msg = format!(
        "{method} {path} HTTP/1.1\r\nHost: entry.test\r\nConnection: close\r\n{headers}\r\n"
    );
    sock.write_all(msg.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    timeout(LIMIT, sock.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    let offset = response.windows(4).position(|s| s == b"\r\n\r\n").unwrap() + 4;
    (
        String::from_utf8(response[..offset].to_vec())
            .unwrap()
            .to_ascii_lowercase(),
        response[offset..].to_vec(),
    )
}

#[tokio::test]
async fn static_site_cache_range_head_and_containment() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let root = dir.join("site");
    fs::create_dir_all(root.join("sub")).unwrap();
    fs::write(root.join("index.html"), "welcome").unwrap();
    fs::write(root.join("sub/index.html"), "nested").unwrap();
    fs::write(root.join("404.html"), "missing").unwrap();
    fs::write(dir.join("outside"), "outside").unwrap();
    symlink("../outside", root.join("link")).unwrap();
    symlink("..", root.join("parent")).unwrap();
    let cfg = Config {
        web_root: root.display().to_string(),
        server_header: "nginx".into(),
        ..config()
    };
    let listener = listen(dir, cfg, None).await;
    let (h, data) = get(dir, "GET", "/", "").await;
    assert!(
        h.starts_with("http/1.1 200")
            && h.contains("content-type: text/html\r\n")
            && h.contains("server: nginx\r\n")
    );
    assert_eq!(data, b"welcome");
    let tag = h.lines().find_map(|s| s.strip_prefix("etag: ")).unwrap();
    assert!(tag.ends_with("-7\""));
    let (h, data) = get(dir, "GET", "/", &format!("If-None-Match: {tag}\r\n")).await;
    assert!(h.starts_with("http/1.1 304") && data.is_empty());
    for (method, length) in [("HEAD", false), ("GET", true)] {
        let (h, data) = get(dir, method, "/", "If-Match: \"wrong\"\r\n").await;
        assert!(h.starts_with("http/1.1 412") && data.is_empty(), "{h}");
        assert_eq!(h.contains("content-length: 0\r\n"), length, "{h}");
        assert!(h.contains("last-modified: ") && h.contains("etag: "), "{h}");
    }
    let (h, data) = get(dir, "GET", "/", "Range: bytes=1-3\r\n").await;
    assert!(h.starts_with("http/1.1 206") && h.contains("content-range: bytes 1-3/7"));
    assert_eq!(data, b"elc");
    let (h, data) = get(dir, "HEAD", "/", "").await;
    assert!(h.contains("content-length: 7") && data.is_empty());
    for path in ["/sub", "/sub/", "/x/../sub/"] {
        assert_eq!(get(dir, "GET", path, "").await.1, b"nested");
    }
    for path in ["/link", "/parent/outside", "/other"] {
        let (h, data) = get(dir, "GET", path, "").await;
        assert!(h.starts_with("http/1.1 404"));
        assert_eq!(data, b"missing");
    }
    for path in ["/%2e%2E/outside", "/x/%2e%2e/../outside", "/x%00", "/x%5cy"] {
        assert!(
            get(dir, "GET", path, "")
                .await
                .0
                .starts_with("http/1.1 400")
        );
    }
    assert!(
        get(dir, "POST", "/", "")
            .await
            .0
            .starts_with("http/1.1 405")
    );
    listener.close().await;
}

async fn raw_peer(dir: &Path) -> UnixStream {
    let mut io = UnixStream::connect(dir.join("relay.sock")).await.unwrap();
    io.write_all(PREFACE).await.unwrap();
    let settings = HEXLOWER.decode(b"00001804000000000000010001000000020000000000040060000000060004000000000408000000000000ef0001").unwrap();
    io.write_all(&settings).await.unwrap();
    let (kind, flags, id, fields) = packet(&mut io).await;
    assert_eq!((kind, flags, id), (4, 0, 0));
    assert_eq!(
        HEXLOWER.encode(&fields),
        "0005001000000003000000fa000600002140000100001000000400100000000900000001"
    );
    assert_eq!(packet(&mut io).await, (8, 0, 0, vec![0, 31, 0, 1]));
    assert_eq!(packet(&mut io).await, (4, 1, 0, vec![]));
    io.write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0]).await.unwrap();
    io
}

#[tokio::test]
async fn unpadded_data_releases_pending_credit_and_overrun_resets_only_the_post() {
    async fn post(io: &mut UnixStream, id: u8) {
        let fields = b"\x83\x01\x0aentry.test\x87\x04\x0c/api/stream/\x1f\x08\x0cBearer token";
        io.write_all(&[0, 0, fields.len() as u8, 1, 4, 0, 0, 0, id])
            .await
            .unwrap();
        io.write_all(fields).await.unwrap();
        let (kind, flags, stream, _) = packet(io).await;
        assert_eq!((kind, flags, stream), (1, 4, u32::from(id)));
    }

    timeout(LIMIT, async {
        let tmp = tempdir().unwrap();
        let mut listener = listen(tmp.path(), config(), None).await;
        let mut io = raw_peer(tmp.path()).await;
        post(&mut io, 1).await;
        let mut app = listener.accept().await.unwrap();
        // Leave 2 KiB in the advertised 1 MiB window. The application
        // reads just 1 KiB, below both the available credit and 4 KiB.
        io.write_all(&[15, 248, 0, 0, 0, 0, 0, 0, 1]).await.unwrap();
        io.write_all(&vec![1; (1 << 20) - 2048]).await.unwrap();
        app.read_exact(&mut [0; 1024]).await.unwrap();
        // A further 1 KiB makes the pending update double the window.
        // No padding, no second application read.
        io.write_all(&[0, 4, 0, 0, 0, 0, 0, 0, 1]).await.unwrap();
        io.write_all(&[2; 1024]).await.unwrap();
        assert_eq!(packet(&mut io).await, (8, 0, 1, vec![0, 0, 4, 0]));
        // One byte over the remaining 2 KiB. Only previously debited
        // DATA is returned to the connection; the next POST still works.
        io.write_all(&[0, 8, 1, 0, 0, 0, 0, 0, 1]).await.unwrap();
        io.write_all(&[3; 2049]).await.unwrap();
        assert_eq!(packet(&mut io).await, (3, 0, 1, vec![0, 0, 0, 3]));
        assert_eq!(packet(&mut io).await, (8, 0, 0, vec![0, 15, 252, 0]));
        post(&mut io, 3).await;
        let mut neighbor = listener.accept().await.unwrap();
        io.write_all(&[0, 0, 1, 0, 1, 0, 0, 0, 3, 42])
            .await
            .unwrap();
        assert_eq!(neighbor.read_u8().await.unwrap(), 42);
        listener.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn go_net_http_probe_frames_on_cleartext_listener() {
    timeout(LIMIT, async {
        let tmp = tempdir().unwrap();
        let listener = listen(tmp.path(), config(), None).await;
        let mut io = raw_peer(tmp.path()).await;
        // GET /api/stream/probe/64k, never-indexed bearer, empty table.
        let request = HEXLOWER.decode(b"82010a656e7472792e746573748704152f6170692f73747265616d2f70726f62652f36346b1f080c42656172657220746f6b656e").unwrap();
        io.write_all(&[0, 0, request.len() as u8, 1, 5, 0, 0, 0, 1]).await.unwrap();
        io.write_all(&request).await.unwrap();
        let (kind, flags, id, fields) = packet(&mut io).await;
        assert_eq!((kind, flags, id), (1, 4, 1));
        // Go capture up to and including the name index for Date.
        assert!(HEXLOWER.encode(&fields).starts_with("3fe11f885886a8eb2127b0bf5f901d75d0620d263d4c1c892a56426c28e95c8471b6d97361"));
        for i in 0..4 {
            let (kind, flags, id, data) = packet(&mut io).await;
            assert_eq!((kind, flags, id, data.len()), (0, 0, 1, 16384));
            assert!(data.iter().enumerate().all(|(j, &v)| v == (((i * 16384 + j) * 31 + 17) % 251) as u8));
        }
        assert_eq!(packet(&mut io).await, (0, 1, 1, vec![]));
        listener.close().await;
    }).await.unwrap();
}

#[tokio::test]
async fn redirect_and_authenticated_probes_share_cover_listener() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let cfg = Config {
        redirect_url: "https://site.test/start".into(),
        ..config()
    };
    let listener = listen(dir, cfg, None).await;
    let auth = "Authorization: Bearer token\r\n";
    let (h, missing) = get(dir, "GET", "/other", "").await;
    assert!(h.starts_with("http/1.1 302") && h.contains("location: https://site.test/start"));
    assert_eq!(get(dir, "POST", "/api/stream/", auth).await.1, missing);
    assert_eq!(
        get(dir, "GET", "/api/stream/probe/204", "").await.1,
        missing
    );
    assert_eq!(
        get(dir, "GET", "/api/stream/probe/204", &auth.repeat(2))
            .await
            .1,
        missing
    );
    assert!(
        get(dir, "TRACE", "/", "")
            .await
            .0
            .starts_with("http/1.1 405")
    );
    assert!(
        get(dir, "GET", "/api/stream/probe/204", auth)
            .await
            .0
            .starts_with("http/1.1 204")
    );
    let (h, data) = get(dir, "HEAD", "/api/stream/probe/64k", auth).await;
    assert!(h.contains("content-length: 65536") && h.contains("cache-control: no-store"));
    assert!(data.is_empty());
    assert_eq!(
        get(dir, "GET", "/api/stream/probe/64k", auth).await.1.len(),
        65536
    );
    listener.close().await;
}

#[derive(Clone)]
struct Dial {
    tls: ClientConfig,
    path: PathBuf,
    calls: Arc<AtomicUsize>,
}

fn tls_pair(dir: &Path, dedicated: bool) -> (tls::Config, Dial) {
    let pair = generate_simple_self_signed(vec!["entry.test".into()]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(pair.cert.der().clone()).unwrap();
    let mut server = if dedicated {
        tunnel()
    } else {
        tls::Config {
            min_version: "1.2".into(),
            max_version: "1.2".into(),
            next_protocol: vec!["h2".into()],
            ..Default::default()
        }
    };
    server.certificate.push(tls::Certificate {
        certificate: pair.cert.pem().into_bytes(),
        key: pair.signing_key.serialize_pem().into_bytes(),
        ..Default::default()
    });
    #[allow(deprecated, reason = "match the explicit M2 TLS provider")]
    let provider = rustls::crypto::ring::default_provider();
    let mut tls = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[if dedicated { &TLS13 } else { &TLS12 }])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.resumption = Resumption::disabled();
    if !dedicated {
        tls.alpn_protocols = vec![b"h2".to_vec()];
    }
    (
        server,
        Dial {
            tls,
            path: dir.join("relay.sock"),
            calls: Arc::default(),
        },
    )
}

async fn secured(dir: &Path, cfg: Config) -> (Box<dyn Listener>, Dial) {
    let (server, dial) = tls_pair(dir, cfg.tls13_tunnel);
    (listen(dir, cfg, Some(server)).await, dial)
}

// A peer that can refuse a stream or withhold headers while other streams
// continue on the same connection.
struct Peer {
    listener: UnixListener,
    acceptor: TlsAcceptor,
}

impl Peer {
    fn new(dir: &Path) -> (Self, Dial) {
        let (server, dial) = tls_pair(dir, false);
        let server = crate::tls::server_config(server, false).unwrap();
        let peer = Self {
            listener: UnixListener::bind(&dial.path).unwrap(),
            acceptor: TlsAcceptor::from(Arc::new(server)),
        };
        (peer, dial)
    }

    async fn accept(
        &self,
    ) -> h2::server::Connection<tokio_rustls::server::TlsStream<UnixStream>, Bytes> {
        let (socket, _) = self.listener.accept().await.unwrap();
        let io = self.acceptor.accept(socket).await.unwrap();
        h2::server::handshake(io).await.unwrap()
    }
}

impl Dial {
    async fn tls(&self, name: &str) -> io::Result<tokio_rustls::client::TlsStream<BoxStream>> {
        self.calls.fetch_add(1, SeqCst);
        let io: BoxStream = Box::new(UnixStream::connect(&self.path).await?);
        TlsConnector::from(Arc::new(self.tls.clone()))
            .connect(ServerName::try_from(name.to_owned()).unwrap(), io)
            .await
    }
}

#[async_trait]
impl VerifiedDial for Dial {
    type Socket = TlsStream<BoxStream>;
    async fn connect(&self, p: &ClientPlan, _: Purpose) -> io::Result<Handshake<Self::Socket>> {
        let tls = self.tls(p.verify_name()).await?;
        let cert = &tls.get_ref().1.peer_certificates().unwrap()[0];
        let (_, cert) = x509_parser::parse_x509_certificate(cert).unwrap();
        let spki = cert.public_key().raw.to_vec();
        Ok(Handshake {
            socket: TlsStream::Client(tls),
            extended_master_secret: true,
            leaf_spki: spki,
        })
    }
    fn export(&self, socket: &Self::Socket, label: &[u8], context: &[u8]) -> io::Result<[u8; 26]> {
        let TlsStream::Client(io) = socket else {
            unreachable!()
        };
        io.get_ref()
            .1
            .export_keying_material([0; 26], label, Some(context))
            .map_err(io::Error::other)
    }
}

#[tokio::test]
async fn max_lanes_replace_a_silent_socket_while_waiting_for_reset_ack() {
    for (profile, reuse_timeout_ms) in [("max-chat", 500), ("max-feed", 500), ("max-chat", 0)] {
        let tmp = tempdir().unwrap();
        let (peer, dial) = Peer::new(tmp.path());
        let cfg = Config {
            traffic_profile: profile.into(),
            reuse_timeout_ms,
            open_timeout_ms: 3000,
            ..config()
        };
        let c = HttpClient::new(client(cfg, super::tls()).unwrap(), dial.clone());
        let cancel = CancellationToken::new();
        let silent = async {
            let (socket, _) = peer.listener.accept().await.unwrap();
            let mut io = peer.acceptor.accept(socket).await.unwrap();
            let mut preface = [0; 24];
            io.read_exact(&mut preface).await.unwrap();
            assert_eq!(preface, PREFACE);
            assert_eq!(packet(&mut io).await.0, 4);
            assert_eq!(packet(&mut io).await.0, 8);
            // SETTINGS_MAX_CONCURRENT_STREAMS = 1, then ACK the client settings.
            io.write_all(&[
                0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 1, 0, 0, 0, 4, 1, 0, 0, 0, 0,
            ])
            .await
            .unwrap();
            let mut frames = [packet(&mut io).await, packet(&mut io).await];
            frames.sort_by_key(|frame| frame.0);
            assert_eq!((frames[0].0, frames[0].2), (1, 1));
            assert_eq!(frames[1], (4, 1, 0, vec![]));
            cancel.cancel();
            assert_eq!(packet(&mut io).await, (3, 0, 1, vec![0, 0, 0, 8]));
            let (kind, flags, id, _) = packet(&mut io).await;
            assert_eq!((kind, flags, id), (6, 0, 0));
            io // Keep the connection open, but never ACK this reset PING.
        };
        let (result, _old) = timeout(LIMIT, async {
            tokio::join!(c.open(&cancel, LIMIT), silent)
        })
        .await
        .unwrap();
        assert!(matches!(result, Err(TransportError::Cancelled)));

        // Even max-feed prefers the primary again after a cancelled open.
        let next = CancellationToken::new();
        if reuse_timeout_ms == 0 {
            // Zero disables the speculative retry. An expired wait on an
            // idle, unusable socket must not poison the next caller too.
            assert!(matches!(
                c.open(&next, Duration::from_millis(50)).await,
                Err(TransportError::TimedOut(_))
            ));
            assert_eq!(dial.calls.load(SeqCst), 1);
        }
        let serve = async {
            let mut fresh = peer.accept().await;
            let (_req, mut respond) = fresh.accept().await.unwrap().unwrap();
            let _reply = respond.send_response(Response::new(()), false).unwrap();
            let _ = fresh.accept().await;
        };
        tokio::select! {
            result = c.open(&next, LIMIT) => { result.unwrap(); }
            () = serve => panic!("early close or extra POST"),
        }
        assert_eq!(dial.calls.load(SeqCst), 2);
    }
}

#[tokio::test]
async fn saturation_opens_a_standard_socket_but_queues_on_max_chat() {
    for (strict, reuse_timeout_ms) in [(false, 0), (true, 0), (true, 500)] {
        let tmp = tempdir().unwrap();
        let (peer, dial) = Peer::new(tmp.path());
        let mut cfg = Config {
            reuse_timeout_ms,
            ..config()
        };
        if strict {
            cfg.traffic_profile = "max-chat".into();
        }
        let client = HttpClient::new(client(cfg, super::tls()).unwrap(), dial.clone());
        let release_slot = strict && reuse_timeout_ms == 0;
        let run = async {
            let cancel = CancellationToken::new();
            let (mut first, _lease) = client.open(&cancel, LIMIT).await.unwrap();
            let second = client.open(&cancel, LIMIT);
            tokio::pin!(second);
            if strict {
                assert!(
                    timeout(Duration::from_millis(40), &mut second)
                        .await
                        .is_err()
                );
                assert_eq!(dial.calls.load(SeqCst), 1);
            }
            if release_slot {
                // Expiry of another waiter cannot evict a busy socket.
                assert!(matches!(
                    client.open(&cancel, Duration::from_millis(50)).await,
                    Err(TransportError::TimedOut(_))
                ));
                first.shutdown().await.unwrap();
                drop(first);
            }
            let (mut second, _) = second.await.unwrap();
            assert_eq!(second.read_u8().await.unwrap(), 42);
            assert_eq!(dial.calls.load(SeqCst), if release_slot { 1 } else { 2 });
        };
        let serve = async {
            let (socket, _) = peer.listener.accept().await.unwrap();
            let io = peer.acceptor.accept(socket).await.unwrap();
            let mut first = h2::server::Builder::new()
                .max_concurrent_streams(1)
                .handshake::<_, Bytes>(io)
                .await
                .unwrap();
            let (_req, mut respond) = first.accept().await.unwrap().unwrap();
            let _reply = respond.send_response(Response::new(()), false).unwrap();
            let mut next;
            let server = if release_slot {
                &mut first
            } else {
                next = tokio::select! {
                    _ = first.accept() => panic!("saturated connection reused"),
                    fresh = peer.accept() => fresh,
                };
                &mut next
            };
            let (_req, mut respond) = server.accept().await.unwrap().unwrap();
            let mut reply = respond.send_response(Response::new(()), false).unwrap();
            reply.send_data(Bytes::from_static(&[42]), true).unwrap();
            let _ = server.accept().await;
        };
        tokio::select! {
            result = timeout(LIMIT,run) => result.unwrap(),
            () = serve => panic!("early close"),
        }
    }
}

#[tokio::test]
async fn flow_control_large_duplex_and_slow_neighbor() {
    timeout(Duration::from_secs(40), async {
        let tmp = tempdir().unwrap();
        let (mut listener, dial) = secured(tmp.path(), config()).await;
        let client = HttpClient::new(client(config(), super::tls()).unwrap(), dial.clone());
        let cancel = CancellationToken::new();
        let (mut a, _) = client.open(&cancel, LIMIT).await.unwrap();
        let mut b = listener.accept().await.unwrap();
        let (mut slow, _) = client.open(&cancel, LIMIT).await.unwrap();
        let mut other = listener.accept().await.unwrap();
        assert_eq!(dial.calls.load(SeqCst), 1);
        // Fill a neighboring receive window. Neither direction of the
        // active stream may stall, even across a whole connection window.
        let delayed = tokio::spawn(async move {
            other.write_all(&vec![19; 7 << 20]).await.unwrap();
            other.shutdown().await.unwrap();
        });
        async fn transfer(
            mut tx: impl tokio::io::AsyncWrite + Unpin,
            mut rx: impl tokio::io::AsyncRead + Unpin,
            value: u8,
        ) {
            let n = (16 << 20) + 77;
            let send = async {
                tx.write_all(&vec![value; n]).await.unwrap();
                tx.shutdown().await.unwrap();
            };
            let receive = async {
                let mut buf = [0; 1379];
                let mut count = 0;
                loop {
                    let got = rx.read(&mut buf).await.unwrap();
                    if got == 0 {
                        break;
                    }
                    assert!(buf[..got].iter().all(|&b| b == value));
                    count += got;
                }
                assert_eq!(count, n);
            };
            tokio::join!(send, receive);
        }
        let (ar, aw) = tokio::io::split(&mut a);
        let (br, bw) = tokio::io::split(&mut b);
        tokio::join!(transfer(aw, br, 1), transfer(bw, ar, 2));
        let mut read = Vec::new();
        slow.read_to_end(&mut read).await.unwrap();
        assert_eq!(read.len(), 7 << 20);
        assert!(read.iter().all(|&v| v == 19));
        delayed.await.unwrap();
        listener.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn refused_post_retries_once_and_silent_reuse_preserves_live_streams() {
    let tmp = tempdir().unwrap();
    let (peer, dial) = Peer::new(tmp.path());
    let cfg = Config {
        reuse_timeout_ms: 500,
        ..config()
    };
    let c = HttpClient::new(client(cfg, super::tls()).unwrap(), dial.clone());
    let run = async {
        let cancel = CancellationToken::new();
        assert!(matches!(
            c.open(&cancel, LIMIT).await,
            Err(TransportError::Chimera("unsent POST retry exhausted"))
        ));
        let (mut a, _) = c.open(&cancel, LIMIT).await.unwrap();
        let (mut b, _) = c.open(&cancel, LIMIT).await.unwrap();
        assert_eq!(dial.calls.load(SeqCst), 2);
        assert_eq!(a.read_u8().await.unwrap(), b'a');
        assert_eq!(b.read_u8().await.unwrap(), b'b');
    };
    let serve = async {
        let mut old = peer.accept().await;
        for _ in 0..2 {
            let (_, mut reply) = old.accept().await.unwrap().unwrap();
            reply.send_reset(h2::Reason::REFUSED_STREAM);
        }
        let (_a, mut reply) = old.accept().await.unwrap().unwrap();
        let mut a = reply.send_response(Response::new(()), false).unwrap();
        let _silent = old.accept().await.unwrap().unwrap();
        // The reused socket makes no progress for one interval. The next
        // attempt must use a fresh connection, leaving the first POST alive.
        let mut fresh = peer.accept().await;
        let (_b, mut reply) = fresh.accept().await.unwrap().unwrap();
        let mut b = reply.send_response(Response::new(()), false).unwrap();
        a.send_data(Bytes::from_static(b"a"), true).unwrap();
        b.send_data(Bytes::from_static(b"b"), true).unwrap();
        tokio::select! {
            _ = old.accept() => panic!("unexpected POST or early close on old socket"),
            _ = fresh.accept() => panic!("unexpected replay or early close"),
        }
    };
    tokio::select! {
        result = timeout(LIMIT, run) => result.unwrap(),
        () = serve => unreachable!(),
    }
}

#[tokio::test]
async fn invalid_probe_payload_is_rejected_without_draining() {
    let tmp = tempdir().unwrap();
    let (peer, dial) = Peer::new(tmp.path());
    let cfg = Config {
        route12: Some(route("")),
        ..config()
    };
    let c = HttpClient::new(client(cfg, super::tls()).unwrap(), dial.clone());
    let serve = async {
        let mut conn = peer.accept().await;
        let (_, mut reply) = conn.accept().await.unwrap().unwrap();
        let ok = Response::builder().status(204).body(()).unwrap();
        reply.send_response(ok, true).unwrap();
        let next = peer.accept();
        tokio::pin!(next);
        let mut second = tokio::select! {
            _ = conn.accept() => next.await,
            second = &mut next => second,
        };
        let (_, mut reply) = second.accept().await.unwrap().unwrap();
        let wrong_length = Response::builder()
            .header("content-length", 1)
            .body(())
            .unwrap();
        let _unending = reply.send_response(wrong_length, false).unwrap();
        let _ = second.accept().await;
        std::future::pending::<()>().await
    };
    let cancel = CancellationToken::new();
    tokio::select! {
        result = timeout(Duration::from_secs(3), c.probe_route12(&cancel)) => {
            assert!(!result.unwrap());
            assert_eq!(dial.calls.load(SeqCst), 2);
        }
        () = serve => unreachable!(),
    }
}

#[tokio::test]
async fn tls12_pooled_streams_bidirectional_metadata_and_listener_close() {
    timeout(LIMIT, async {
        let tmp = tempdir().unwrap();
        let (mut listener, dial) = secured(tmp.path(), config()).await;
        let mut cfg = config();
        cfg.headers.insert("X-Trust".into(), "yes".into());
        cfg.headers
            .insert("X-Forwarded-For".into(), "192.0.2.1, 192.0.2.2".into());
        let client = HttpClient::new(client(cfg, super::tls()).unwrap(), dial.clone());
        let cancel = CancellationToken::new();
        let (mut a, lease) = client.open(&cancel, LIMIT).await.unwrap();
        assert!(lease.is_none());
        let mut b = listener.accept().await.unwrap();
        let Some(StreamAddr::Ip(peer)) = b.peer_addr().unwrap() else {
            panic!("missing XFF peer")
        };
        assert_eq!(peer.to_string(), "192.0.2.1:0");
        assert_eq!(b.tls_info().unwrap().version, TlsVersion::Tls12);
        assert_eq!(a.tls_info().unwrap().alpn, Some(&b"h2"[..]));
        let (mut a2, _) = client.open(&cancel, LIMIT).await.unwrap();
        let mut b2 = listener.accept().await.unwrap();
        cancel.cancel();
        client.retire();
        assert_eq!(dial.calls.load(SeqCst), 1);
        let payload = vec![5; 128 * 1024 + 1];
        a.write_all(&payload).await.unwrap();
        b2.write_all(b"hello").await.unwrap();
        assert_eq!(a2.read_u8().await.unwrap(), b'h');
        let mut buf = vec![0; payload.len()];
        b.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, payload);
        a.shutdown().await.unwrap();
        assert_eq!(b.read(&mut buf).await.unwrap(), 0);
        b.write_all(b"end").await.unwrap();
        b.shutdown().await.unwrap();
        let mut data = Vec::new();
        a.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"end");
        listener.close().await;
        for _ in 0..2 {
            assert_eq!(
                b2.read_u8().await.unwrap_err().kind(),
                io::ErrorKind::ConnectionAborted
            );
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tls12_http1_cover_and_http2_denied_post() {
    let tmp = tempdir().unwrap();
    let (listener, mut dial) = secured(
        tmp.path(),
        Config {
            redirect_url: "https://site.test/".into(),
            ..config()
        },
    )
    .await;
    let cfg = Config {
        token: "wrong".into(),
        ..config()
    };
    let c = HttpClient::new(client(cfg, super::tls()).unwrap(), dial.clone());
    assert!(matches!(
        c.open(&CancellationToken::new(), LIMIT).await,
        Err(TransportError::HttpStatus(302))
    ));
    assert_eq!(dial.calls.load(SeqCst), 1);
    dial.tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let mut socket = dial.tls("entry.test").await.unwrap();
    assert_eq!(socket.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
    socket
        .write_all(b"GET / HTTP/1.1\r\nHost: entry.test\r\n\r\n")
        .await
        .unwrap();
    let mut status = [0; 12];
    timeout(LIMIT, socket.read_exact(&mut status))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&status, b"HTTP/1.1 302");
    listener.close().await;
}

#[tokio::test]
async fn tls13_tunnel_greeting_control_exporter_and_fresh_probes() {
    timeout(LIMIT, async {
        let tmp = tempdir().unwrap();
        let (mut listener, dial) = secured(
            tmp.path(),
            Config {
                tls13_tunnel: true,
                ..config()
            },
        )
        .await;
        let cfg = Config {
            traffic_profile: "max-chat".into(),
            route12: Some(route("tls13-full")),
            ..config()
        };
        let c = HttpClient::new(client(cfg, tunnel()).unwrap(), dial.clone());
        let cancel = CancellationToken::new();
        assert!(!c.probe_route12(&cancel).await);
        assert_eq!(dial.calls.load(SeqCst), 2);
        let (mut a, lease) = c.open(&cancel, LIMIT).await.unwrap();
        let lease = lease.unwrap();
        assert_eq!(lease.mode, Control::Exporter);
        let mut b = listener.accept().await.unwrap();
        let info = b.tls_info().unwrap();
        assert_eq!(info.version, TlsVersion::Tls13);
        assert_eq!(info.alpn, None);
        assert_eq!(info.server_name, Some("entry.test"));
        assert!(!info.resumed);
        let mut control = dial.tls("entry.test").await.unwrap();
        companion::expect_greeting(&mut control).await.unwrap();
        for round in 1..=2 {
            companion::exchange(&mut control, "token", round)
                .await
                .unwrap();
        }
        assert!(companion::exchange(&mut control, "wrong", 3).await.is_err());
        a.write_all(b"data").await.unwrap();
        assert_eq!(b.read_u8().await.unwrap(), b'd');
        listener.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn encrypted_companion_records_are_46_and_32_bytes() {
    use tokio_util::io::{InspectReader, InspectWriter};
    timeout(LIMIT, async {
        let tmp = tempdir().unwrap();
        let (listener, dial) = secured(
            tmp.path(),
            Config {
                tls13_tunnel: true,
                ..config()
            },
        )
        .await;
        let sent = AtomicUsize::new(0);
        let received = AtomicUsize::new(0);
        let io = UnixStream::connect(&dial.path).await.unwrap();
        let io = InspectWriter::new(io, |b: &[u8]| {
            sent.fetch_add(b.len(), SeqCst);
        });
        let io = InspectReader::new(io, |b: &[u8]| {
            received.fetch_add(b.len(), SeqCst);
        });
        let mut control = TlsConnector::from(Arc::new(dial.tls))
            .connect(ServerName::try_from("entry.test").unwrap(), io)
            .await
            .unwrap();
        companion::expect_greeting(&mut control).await.unwrap();
        for round in 1..=3 {
            sent.store(0, SeqCst);
            received.store(0, SeqCst);
            companion::exchange(&mut control, "token", round)
                .await
                .unwrap();
            assert_eq!((sent.load(SeqCst), received.load(SeqCst)), (46, 32));
        }
        listener.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tls13_listener_rejects_even_unrecognized_alpn_and_wrong_sni() {
    let tmp = tempdir().unwrap();
    let (listener, mut dial) = secured(
        tmp.path(),
        Config {
            tls13_tunnel: true,
            ..config()
        },
    )
    .await;
    assert!(dial.tls("wrong.test").await.is_err());
    dial.tls.alpn_protocols = vec![b"unknown".to_vec()];
    assert!(dial.tls("entry.test").await.is_err());
    listener.close().await;
}

#[tokio::test]
async fn breaker_over_independent_tls_connections() {
    timeout(LIMIT, async {
        let tmp = tempdir().unwrap();
        let (mut listener, dial) = secured(tmp.path(), config()).await;
        let cfg = Config {
            mode: "chimera-16kb".into(),
            breaker_pipeline: true,
            ..config()
        };
        let c = HttpClient::new(client(cfg, super::tls()).unwrap(), dial.clone());
        let b = c.breaker().unwrap();
        b.open().await.unwrap();
        let mut server = listener.accept().await.unwrap();
        let (mut app, worker) = duplex(8192);
        let cancel = CancellationToken::new();
        let drive = async {
            let data: Vec<_> = (0..48001).map(|i| (i % 251) as u8).collect();
            let mut out = vec![0; data.len()];
            tokio::try_join!(app.write_all(&data), server.read_exact(&mut out)).unwrap();
            assert_eq!(out, data);
            let mut reply = Vec::new();
            tokio::try_join!(
                async {
                    server.write_all(&data).await?;
                    server.shutdown().await
                },
                app.read_to_end(&mut reply)
            )
            .unwrap();
            assert_eq!(reply, data);
        };
        let (result, ()) = tokio::join!(b.run(worker, cancel), drive);
        result.unwrap();
        assert!(dial.calls.load(SeqCst) >= 12);
        listener.close().await;
    })
    .await
    .unwrap();
}

async fn h2_get(
    sender: &mut h2::client::SendRequest<Bytes>,
    uri: &str,
) -> Response<h2::RecvStream> {
    let request = Request::get(uri)
        .header("Authorization", "Bearer token")
        .body(())
        .unwrap();
    sender.send_request(request, true).unwrap().0.await.unwrap()
}

#[tokio::test]
async fn cleartext_http2_preface_and_cover() {
    let tmp = tempdir().unwrap();
    let listener = listen(tmp.path(), config(), None).await;
    let socket = UnixStream::connect(tmp.path().join("relay.sock"))
        .await
        .unwrap();
    let (mut tx, driver) = h2::client::handshake(socket).await.unwrap();
    tokio::spawn(driver);
    let ok = timeout(
        LIMIT,
        h2_get(&mut tx, "http://entry.test/api/stream/probe/204"),
    )
    .await
    .unwrap();
    assert_eq!(ok.status(), 204);
    let missing = h2_get(&mut tx, "http://other.test/api/stream/probe/204").await;
    assert_eq!(missing.status(), 404);
    listener.close().await;
}
