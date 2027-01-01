//! Base sockets deliberately bypass FinalMask. One connected socket per
//! UDP resolver, one reusable TCP/TLS connection per stream worker.

use std::{
    io,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, SystemTime},
};

use bytes::{Buf, Bytes};
use http::{Method, Request, Uri, header};
use http_body_util::Full;
use hyper::client::conn::{http1, http2};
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
use xrustcore_util::http::resolver;

use super::super::XdnsResolver;
use super::{InvalidMask, MAX_DELAY, TransportError, UDP_SIZE};
use crate::{
    BoxStream, DialContext, MemoryStreamConfig, SecurityType, finalmask::BaseDialer, quic, tls,
};

const PROFILE: quic::Profile = quic::Profile::Xhttp { keep_alive: None };

pub(super) type Answer = (usize, Vec<u8>, Option<SocketAddr>);
type Answers = mpsc::Sender<Answer>;
type Body = Full<Bytes>;

fn endpoint(c: &XdnsResolver) -> Result<(Destination, Option<Uri>), TransportError> {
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
            let uri: Uri = c.addr.parse().map_err(|_| bad())?;
            if uri.scheme_str() != Some("https")
                || uri.port_u16() == Some(0)
                || uri.authority().is_none_or(|a| a.as_str().contains('@'))
            {
                return Err(bad());
            }
            let host = Address::parse_host(uri.host().ok_or_else(bad)?)?;
            let dest =
                Destination::new(Network::Tcp, host, Port::new(uri.port_u16().unwrap_or(443)))?;
            Ok((dest, Some(uri)))
        }
        _ => Err(InvalidMask("unknown XDNS resolver type")),
    }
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
        if let Some(tls) = c.tls_config {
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
            shared: Mutex::new(None),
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
    uri: Option<Uri>,
    h3: bool,
    shared: Mutex<Option<(Mux, Driver)>>,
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
    H1(http1::SendRequest<Body>, Driver),
    Shared(Mux, Option<SocketAddr>),
}

#[derive(Clone)]
enum Mux {
    H2(http2::SendRequest<Body>),
    H3(
        h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
        Arc<quic::Rate>,
    ),
}

impl Pool {
    async fn connect(&self) -> Result<Conn, TransportError> {
        if self.uri.is_none() {
            return Ok(Conn::Tcp(
                self.options.dial_tcp(&self.ctx.destination).await?,
            ));
        }
        // All workers on multiplexed protocols share one live connection.
        let mut shared = self.shared.lock().await;
        if let Some((mux, driver)) = &*shared
            && !driver.0.is_finished()
        {
            return Ok(Conn::Shared(mux.clone(), driver.1));
        }
        if self.h3 {
            let setup = quic::Setup::parse(&self.ctx.stream_config, PROFILE)?;
            let link = setup.connect_resolver(&self.ctx, &self.options).await?;
            let peer = Some(link.conn.remote_address());
            let (mut driver, sender) = h3::client::builder()
                .send_grease(false)
                .max_field_section_size(16 * 1024)
                .build(h3_quinn::Connection::new(link.conn))
                .await?;
            let mux = Mux::H3(sender, link.rate);
            *shared = Some((
                mux.clone(),
                Driver(
                    tokio::spawn(async move {
                        driver.wait_idle().await;
                    }),
                    peer,
                ),
            ));
            return Ok(Conn::Shared(mux, peer));
        }
        let stream = self.options.dial_tcp(&self.ctx.destination).await?;
        let peer = super::super::ip_socket(stream.peer_addr().ok().flatten());
        let stream = tls::Client::prepare(&self.ctx)
            .await?
            .connect(stream)
            .await?;
        if stream.tls_info().and_then(|i| i.alpn) == Some(b"h2") {
            let (sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                .await
                .map_err(io::Error::other)?;
            let mux = Mux::H2(sender);
            *shared = Some((
                mux.clone(),
                Driver(
                    tokio::spawn(async move {
                        let _ = conn.await;
                    }),
                    peer,
                ),
            ));
            Ok(Conn::Shared(mux, peer))
        } else {
            let (sender, conn) = http1::handshake(TokioIo::new(stream))
                .await
                .map_err(io::Error::other)?;
            Ok(Conn::H1(
                sender,
                Driver(
                    tokio::spawn(async move {
                        let _ = conn.await;
                    }),
                    peer,
                ),
            ))
        }
    }

    async fn exchange(
        &self,
        conn: &mut Option<Conn>,
        bytes: Vec<u8>,
    ) -> Result<Vec<u8>, TransportError> {
        let conn = match conn {
            Some(c) => c,
            None => conn.insert(self.connect().await?),
        };
        if let Conn::Tcp(socket) = conn {
            socket.write_u16(bytes.len() as u16).await?;
            socket.write_all(&bytes).await?;
            let n = usize::from(socket.read_u16().await?);
            if !(12..=UDP_SIZE).contains(&n) {
                return Err(io::Error::from(io::ErrorKind::InvalidData).into());
            }
            let mut out = vec![0; n];
            socket.read_exact(&mut out).await?;
            return Ok(out);
        }
        let uri = self
            .uri
            .as_ref()
            .ok_or(InvalidMask("missing XDNS DoH URL"))?;
        let req = if matches!(conn, Conn::H1(..)) {
            Request::post(uri.path_and_query().map_or("/", |p| p.as_str())).header(
                header::HOST,
                uri.authority()
                    .ok_or(InvalidMask("missing XDNS DoH authority"))?
                    .as_str(),
            )
        } else {
            Request::post(uri.clone())
        };
        let req = req
            .header(header::ACCEPT, "application/dns-message")
            .header(header::CONTENT_TYPE, "application/dns-message")
            .header(header::CONTENT_LENGTH, bytes.len());
        if let Conn::Shared(Mux::H3(tx, rate), _) = conn {
            let mut req = req
                .version(http::Version::HTTP_3)
                .body(())
                .map_err(io::Error::other)?;
            let gzip = resolver::request_gzip(&Method::POST, req.headers_mut());
            let mut stream = tx.send_request(req).await?;
            let mut delay = None;
            std::future::poll_fn(|cx| {
                rate.write(cx, &mut delay, bytes.len(), |_, n| {
                    std::task::Poll::Ready(Ok(n))
                })
            })
            .await?;
            stream.send_data(Bytes::from(bytes)).await?;
            stream.finish().await?;
            let mut resp = stream.recv_response().await?;
            self.status(&resp).await?;
            let mut reply = resolver::Body::new(resp.headers_mut(), gzip, UDP_SIZE);
            while let Some(mut chunk) = stream.recv_data().await? {
                while chunk.has_remaining() {
                    let data = chunk.chunk();
                    reply.push(data)?;
                    chunk.advance(data.len());
                }
            }
            return Ok(reply.finish()?);
        }
        let mut req = req
            .body(Full::new(Bytes::from(bytes)))
            .map_err(io::Error::other)?;
        let gzip = resolver::request_gzip(&Method::POST, req.headers_mut());
        let resp = match conn {
            Conn::H1(tx, _driver) => {
                tx.ready().await?;
                tx.send_request(req).await
            }
            Conn::Shared(Mux::H2(tx), _) => {
                tx.ready().await?;
                tx.send_request(req).await
            }
            _ => return Err(InvalidMask("expected XDNS HTTPS")),
        }
        .map_err(io::Error::other)?;
        self.status(&resp).await?;
        Ok(resolver::read(resp, gzip, UDP_SIZE)
            .await
            .map_err(io::Error::from)?)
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
                        Some(Conn::H1(_, driver)) => driver.1,
                        Some(Conn::Shared(_, peer)) => *peer,
                        None => None,
                    };
                    let _ = self.incoming.try_send((self.index, reply, peer));
                }
                _ => conn = None,
            }
        }
    }
}
