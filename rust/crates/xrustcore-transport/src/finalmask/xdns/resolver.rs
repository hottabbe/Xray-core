//! Base sockets deliberately bypass FinalMask. One connected socket per
//! UDP resolver, one reusable TCP/TLS connection per stream worker.

use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime},
};

use bytes::{Buf, Bytes};
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Uri, header};
use http_body_util::Full;
use hyper::{
    body::Body as HttpBody,
    client::conn::{http1, http2},
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{Mutex, mpsc},
    task::{JoinHandle, JoinSet},
    time::{Instant, timeout},
};
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proto::TypedMessage;
use xrustcore_session::CancellationToken;
use xrustcore_util::http::{self as http_util, Url, h2, resolver};

use super::super::XdnsResolver;
use super::{InvalidMask, MAX_DELAY, TransportError, UDP_SIZE};
use crate::{
    AsyncStream, BoxStream, DialContext, MemoryStreamConfig, SecurityType, finalmask::BaseDialer,
    http_common::headers, quic, tls,
};

const PROFILE: quic::Profile = quic::Profile::Xhttp { keep_alive: None };

pub(super) type Answer = (usize, Vec<u8>, Option<SocketAddr>);
type Answers = mpsc::Sender<Answer>;
type Body = Full<Bytes>;

fn endpoint(c: &XdnsResolver) -> Result<(Destination, Option<Url>), TransportError> {
    let bad = || InvalidMask("invalid XDNS resolver address");
    match c.r#type.as_str() {
        "tcp" | "udp" => {
            let dest: Destination = format!("{}:{}", c.r#type, c.addr)
                .parse()
                .map_err(|_| bad())?;
            if dest.port.get() == 0 {
                return Err(bad());
            }
            Ok((dest, None))
        }
        "https" => {
            let url = http_util::parse_url(&c.addr).map_err(|_| bad())?;
            if url.scheme() != "https" || url.port() == Some(0) {
                return Err(bad());
            }
            Ok((http_destination(&url)?, Some(url)))
        }
        _ => Err(InvalidMask("unknown XDNS resolver type")),
    }
}

fn http_destination(url: &Url) -> Result<Destination, TransportError> {
    const BAD: TransportError = InvalidMask("invalid XDNS DoH URL");
    let host = Address::parse_host(url.host_str().ok_or(BAD)?)?;
    let port = Port::new(
        url.port_or_known_default()
            .filter(|port| *port != 0)
            .ok_or(BAD)?,
    );
    Ok(Destination::new(Network::Tcp, host, port)?)
}

pub(super) fn validate(resolvers: &[XdnsResolver]) -> Result<(), TransportError> {
    let mut total = 0;
    for c in resolvers {
        let (_, uri) = endpoint(c)?;
        if !(0..=256).contains(&c.worker) {
            return Err(InvalidMask("invalid XDNS worker count"));
        }
        total += if c.r#type == "udp" {
            1
        } else if c.worker == 0 {
            32
        } else {
            c.worker
        };
        if total > 512 {
            return Err(InvalidMask("too many XDNS resolver workers"));
        }
        if uri.is_some() {
            c.tls_config
                .as_ref()
                .ok_or(InvalidMask("XDNS DoH requires tlsConfig"))?;
        }
    }
    Ok(())
}

pub(super) async fn start(
    workers: &mut JoinSet<()>,
    options: &BaseDialer,
    c: XdnsResolver,
    index: usize,
    incoming: Answers,
    env: &xrustcore_util::PlatformEnv,
) -> Result<mpsc::Sender<Vec<u8>>, TransportError> {
    let (dest, uri) = endpoint(&c)?;
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
    if dest.network == Network::Udp {
        let socket = options.dial_udp(&dest).await?;
        let peer = socket.peer_addr()?;
        workers.spawn(async move {
            let mut buf = vec![0; super::super::UDP_READ_SIZE];
            loop {
                tokio::select! {
                    packet = rx.recv() => {
                        let Some(p) = packet else { return };
                        let _ = socket.send(&p).await;
                    }
                    packet = socket.recv(&mut buf) => match packet {
                        Ok(n) if n <= UDP_SIZE => { let _ = incoming.try_send((index, buf[..n].to_vec(), Some(peer))); }
                        Ok(_) => {}
                        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {}
                        Err(_) => return,
                    }
                }
            }
        });
    } else {
        let mut memory = MemoryStreamConfig::default();
        let h3 = uri.is_some()
            && c.tls_config
                .as_ref()
                .is_some_and(|t| t.next_protocol == ["h3"]);
        let mut browser = h2::Browser::Chromium;
        if let Some(tls) = c.tls_config {
            browser = headers::browser(&tls.fingerprint).0;
            memory.security_type = SecurityType::Tls;
            memory.security_settings = Some(TypedMessage::pack(&tls));
        }
        if h3 {
            memory.finalmask.platform_env = Some(env.clone());
            memory.quic_params = c.quic_config;
            quic::Setup::parse(&memory, PROFILE)?;
        }
        let ctx = DialContext::new(dest, Arc::new(memory), CancellationToken::new());
        if uri.is_some() {
            tls::Client::prepare(&ctx).await?;
        }
        let pool = Arc::new(Pool {
            options: options.clone(),
            ctx,
            uri,
            h3,
            browser,
            fallback: AtomicBool::new(false),
            shared: Mutex::new(HashMap::new()),
            rx: Mutex::new(rx),
            cooldown: Mutex::new(Instant::now()),
            incoming,
            index,
        });
        for _ in 0..if c.worker == 0 { 32 } else { c.worker } {
            workers.spawn(pool.clone().worker());
        }
    }
    Ok(tx)
}

struct Pool {
    options: BaseDialer,
    ctx: DialContext,
    uri: Option<Url>,
    h3: bool,
    browser: h2::Browser,
    fallback: AtomicBool,
    shared: Mutex<HashMap<Destination, Shared>>,
    rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    cooldown: Mutex<Instant>,
    incoming: Answers,
    index: usize,
}

struct Driver(JoinHandle<()>, Option<SocketAddr>);

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

enum Conn {
    Tcp(BoxStream),
    H1(http1::SendRequest<Body>, Driver, Destination),
    Shared(Mux, Option<SocketAddr>, Destination),
}

#[derive(Clone)]
enum Mux {
    H2(h2::Sender),
    FallbackH2(http2::SendRequest<Body>, Arc<Driver>),
    H3(
        h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
        Arc<quic::Rate>,
        Arc<Driver>,
    ),
}

struct Shared {
    mux: Mux,
    peer: Option<SocketAddr>,
}

impl Shared {
    fn is_open(&self) -> bool {
        match &self.mux {
            Mux::H2(sender) => !sender.is_closed(),
            Mux::FallbackH2(sender, driver) => !sender.is_closed() && !driver.0.is_finished(),
            Mux::H3(_, _, driver) => !driver.0.is_finished(),
        }
    }

    fn connection(&self, dest: Destination) -> Conn {
        Conn::Shared(self.mux.clone(), self.peer, dest)
    }
}

enum Reply {
    Answer(Vec<u8>),
    Redirect(StatusCode, HeaderValue),
}

impl Pool {
    async fn connect(&self, dest: Destination) -> Result<Conn, TransportError> {
        // All workers on multiplexed protocols share one live connection.
        let mut shared = self.shared.lock().await;
        if let Some(conn) = shared.get(&dest).filter(|conn| conn.is_open()) {
            return Ok(conn.connection(dest));
        }
        shared.retain(|_, conn| conn.is_open());
        let ctx = DialContext::new(
            dest.clone(),
            self.ctx.stream_config.clone(),
            self.ctx.cancel.clone(),
        );
        let cached = if self.h3 {
            let setup = quic::Setup::parse(&ctx.stream_config, PROFILE)?;
            let link = setup.connect_resolver(&ctx, &self.options).await?;
            let peer = Some(link.conn.remote_address());
            let (mut driver, sender) = h3::client::builder()
                .send_grease(false)
                .max_field_section_size(16 * 1024)
                .build(h3_quinn::Connection::new(link.conn))
                .await?;
            Shared {
                mux: Mux::H3(
                    sender,
                    link.rate,
                    Arc::new(Driver(
                        tokio::spawn(async move {
                            driver.wait_idle().await;
                        }),
                        peer,
                    )),
                ),
                peer,
            }
        } else {
            let mut stream = self.dial_tls(&ctx).await?;
            let mut fallback = self.fallback.load(Ordering::Relaxed);
            if !fallback && !negotiates_h2(stream.as_ref()) {
                // Go closes the browser transport's failed ALPN connection
                // and replays the query through its ordinary HTTP transport.
                self.fallback.store(true, Ordering::Relaxed);
                shared.clear();
                drop(stream);
                stream = self.dial_tls(&ctx).await?;
                fallback = true;
            }
            let peer = super::super::ip_socket(stream.peer_addr().ok().flatten());
            if !negotiates_h2(stream.as_ref()) {
                let (sender, conn) = http1::Builder::new()
                    .title_case_headers(true)
                    .handshake(TokioIo::new(stream))
                    .await
                    .map_err(io::Error::other)?;
                return Ok(Conn::H1(
                    sender,
                    Driver(
                        tokio::spawn(async move {
                            let _ = conn.await;
                        }),
                        peer,
                    ),
                    dest,
                ));
            }
            let mux = if fallback {
                let (sender, driver) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                    .await
                    .map_err(io::Error::other)?;
                Mux::FallbackH2(
                    sender,
                    Arc::new(Driver(
                        tokio::spawn(async move {
                            let _ = driver.await;
                        }),
                        peer,
                    )),
                )
            } else {
                Mux::H2(
                    h2::Config::browser_doh(self.browser)
                        .handshake(stream)
                        .await?,
                )
            };
            Shared { mux, peer }
        };
        let conn = cached.connection(dest.clone());
        if shared.len() < 16 {
            shared.insert(dest, cached);
        }
        Ok(conn)
    }

    async fn dial_tls(&self, ctx: &DialContext) -> Result<BoxStream, TransportError> {
        let stream = self.options.dial_tcp(&ctx.destination).await?;
        tls::Client::prepare(ctx).await?.connect(stream).await
    }

    async fn exchange(
        &self,
        conn: &mut Option<Conn>,
        bytes: Vec<u8>,
    ) -> Result<Vec<u8>, TransportError> {
        let Some(initial) = &self.uri else {
            if conn.is_none() {
                *conn = Some(Conn::Tcp(
                    self.options.dial_tcp(&self.ctx.destination).await?,
                ));
            }
            let Some(Conn::Tcp(socket)) = conn else {
                return Err(InvalidMask("expected XDNS TCP"));
            };
            socket.write_u16(bytes.len() as u16).await?;
            socket.write_all(&bytes).await?;
            let n = usize::from(socket.read_u16().await?);
            if !(12..=UDP_SIZE).contains(&n) {
                return Err(io::Error::from(io::ErrorKind::InvalidData).into());
            }
            let mut out = vec![0; n];
            socket.read_exact(&mut out).await?;
            return Ok(out);
        };
        let mut original = HeaderMap::new();
        for name in [header::ACCEPT, header::CONTENT_TYPE] {
            original.insert(name, HeaderValue::from_static("application/dns-message"));
        }
        let mut headers = original.clone();
        let mut url = initial.clone();
        let mut method = Method::POST;
        let mut body = Bytes::from(bytes);
        let mut strip_sensitive = false;
        for hop in 0..10 {
            if url.scheme() != "https" {
                return Err(InvalidMask("unsupported XDNS DoH redirect scheme"));
            }
            let dest = http_destination(&url)?;
            let usable = match conn {
                Some(Conn::H1(sender, _, target)) => *target == dest && !sender.is_closed(),
                Some(Conn::Shared(Mux::H2(sender), _, target)) => {
                    *target == dest && !sender.is_closed() && !self.fallback.load(Ordering::Relaxed)
                }
                Some(Conn::Shared(Mux::FallbackH2(sender, _), _, target)) => {
                    *target == dest && !sender.is_closed()
                }
                Some(Conn::Shared(Mux::H3(_, _, driver), _, target)) => {
                    *target == dest && !driver.0.is_finished()
                }
                _ => false,
            };
            if !usable {
                *conn = Some(self.connect(dest).await?);
            }
            let mut target = http_util::without_credentials(&url);
            target.set_fragment(None);
            let uri: Uri = target.as_str().parse().map_err(io::Error::other)?;
            let mut hop_headers = headers.clone();
            if let Some(auth) = http_util::basic_auth(&url) {
                hop_headers.entry(header::AUTHORIZATION).or_insert(auth);
            }
            if method == Method::POST {
                hop_headers.insert(header::CONTENT_LENGTH, HeaderValue::from(body.len()));
            }
            let gzip = resolver::request_gzip(&method, &mut hop_headers);
            let conn = conn.as_mut().expect("connected above");
            let mut req = Request::builder().method(method.clone());
            req = if matches!(conn, Conn::H1(..)) {
                hop_headers.insert(
                    header::HOST,
                    HeaderValue::from_str(
                        uri.authority()
                            .ok_or(InvalidMask("missing XDNS DoH authority"))?
                            .as_str(),
                    )
                    .map_err(io::Error::other)?,
                );
                req.uri(uri.path_and_query().map_or("/", |p| p.as_str()))
            } else {
                req.uri(uri)
            };
            let mut req = req
                .body(Full::new(body.clone()))
                .map_err(io::Error::other)?;
            *req.headers_mut() = hop_headers;
            let (status, location) = match self.http_exchange(conn, req, &body, gzip).await? {
                Reply::Answer(reply) => return Ok(reply),
                Reply::Redirect(status, location) => (status, location),
            };
            let next = http_util::resolve_location(&url, &location)?;
            if hop == 9 {
                return Err(InvalidMask("stopped after 10 XDNS DoH redirects"));
            }
            if matches!(status.as_u16(), 301..=303) {
                method = Method::GET;
                body = Bytes::new();
            }
            // Go copies headers from the initial request at every hop.
            let redirected = http_util::redirect_headers(
                &original,
                initial,
                &url,
                &next,
                &mut strip_sensitive,
                method == Method::GET,
            )?;
            url = next;
            headers = redirected;
        }
        unreachable!("the last redirect returns an error")
    }

    async fn http_exchange(
        &self,
        conn: &mut Conn,
        req: Request<Body>,
        bytes: &Bytes,
        gzip: bool,
    ) -> Result<Reply, TransportError> {
        if let Conn::Shared(Mux::H3(tx, rate, _), _, _) = conn {
            let mut req = req.map(|_| ());
            *req.version_mut() = http::Version::HTTP_3;
            let mut stream = tx.send_request(req).await?;
            let mut delay = None;
            std::future::poll_fn(|cx| {
                rate.write(cx, &mut delay, bytes.len(), |_, n| {
                    std::task::Poll::Ready(Ok(n))
                })
            })
            .await?;
            if !bytes.is_empty() {
                stream.send_data(bytes.clone()).await?;
            }
            stream.finish().await?;
            let mut resp = stream.recv_response().await?;
            if let Some(location) = resolver::redirect_location(&resp) {
                return Ok(Reply::Redirect(resp.status(), location));
            }
            self.status(&resp).await?;
            let mut reply = resolver::Body::new(resp.headers_mut(), gzip, UDP_SIZE);
            while let Some(mut chunk) = stream.recv_data().await? {
                while chunk.has_remaining() {
                    let data = chunk.chunk();
                    reply.push(data)?;
                    chunk.advance(data.len());
                }
            }
            return Ok(Reply::Answer(reply.finish()?));
        }
        match conn {
            Conn::H1(tx, _, _) => {
                tx.ready().await.map_err(io::Error::other)?;
                let resp = tx.send_request(req).await.map_err(io::Error::other)?;
                self.http_response(resp, gzip).await
            }
            Conn::Shared(Mux::H2(tx), _, _) => {
                let mut req = req;
                // The browser encoder omits an explicitly empty value but
                // adds Go's default agent when the header is absent.
                req.headers_mut()
                    .insert(header::USER_AGENT, HeaderValue::from_static(""));
                let resp = tx.exchange(req).await?;
                self.http_response(resp, gzip).await
            }
            Conn::Shared(Mux::FallbackH2(tx, _), _, _) => {
                tx.ready().await.map_err(io::Error::other)?;
                let resp = tx.send_request(req).await.map_err(io::Error::other)?;
                self.http_response(resp, gzip).await
            }
            _ => Err(InvalidMask("expected XDNS HTTPS")),
        }
    }

    async fn http_response<B>(
        &self,
        resp: http::Response<B>,
        gzip: bool,
    ) -> Result<Reply, TransportError>
    where
        B: HttpBody<Data = Bytes> + Unpin,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        if let Some(location) = resolver::redirect_location(&resp) {
            let status = resp.status();
            resolver::drain_redirect(resp.into_body()).await;
            return Ok(Reply::Redirect(status, location));
        }
        self.status(&resp).await?;
        Ok(Reply::Answer(
            resolver::read(resp, gzip, UDP_SIZE)
                .await
                .map_err(io::Error::from)?,
        ))
    }

    async fn status<B>(&self, resp: &http::Response<B>) -> Result<(), TransportError> {
        if resp.status() == 429
            && let Some(s) = resp
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|s| s.to_str().ok())
        {
            let wait = s
                .parse::<u32>()
                .ok()
                .map(|n| Duration::from_secs(n.into()))
                .or_else(|| {
                    httpdate::parse_http_date(s)
                        .ok()?
                        .duration_since(SystemTime::now())
                        .ok()
                });
            if let Some(d) = wait {
                let mut until = self.cooldown.lock().await;
                *until = (*until).max(Instant::now() + d);
            }
        }
        if resp.status() != 200 {
            return Err(TransportError::HttpStatus(resp.status().as_u16()));
        }
        Ok(())
    }

    async fn worker(self: Arc<Self>) {
        let mut conn = None;
        loop {
            let packet = self.rx.lock().await.recv().await;
            let Some(packet) = packet else { return };
            if Instant::now() < *self.cooldown.lock().await {
                continue;
            }
            match timeout(MAX_DELAY, self.exchange(&mut conn, packet)).await {
                Ok(Ok(reply)) => {
                    let peer = match &conn {
                        Some(Conn::Tcp(socket)) => {
                            super::super::ip_socket(socket.peer_addr().ok().flatten())
                        }
                        Some(Conn::H1(_, driver, _)) => driver.1,
                        Some(Conn::Shared(_, peer, _)) => *peer,
                        None => None,
                    };
                    let _ = self.incoming.try_send((self.index, reply, peer));
                }
                _ => conn = None,
            }
        }
    }
}

fn negotiates_h2(stream: &dyn AsyncStream) -> bool {
    stream.tls_info().and_then(|info| info.alpn) == Some(b"h2")
}
