use std::{
    future::Future,
    io,
    net::IpAddr,
    pin::Pin,
    sync::{Arc, LazyLock},
    task::{Context, Poll},
    time::Duration,
};

use http::{Method, Request, StatusCode, Uri, header};
use http_body_util::Empty;
use hyper::body::Bytes;
use hyper_util::{
    client::legacy::connect::{Connected, Connection, HttpConnector},
    rt::TokioIo,
};
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::timeout,
};
use tokio_rustls::TlsConnector;
use tower_service::Service;
use url::Url;

use super::{ConnectionUsed, basic_auth, http_error, proxy::ProxyConfig, timed_out};

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}
type Io = Box<dyn Stream>;

#[derive(Clone)]
pub(super) struct Connector {
    tcp: HttpConnector,
    unix_socket: Option<Arc<str>>,
    proxies: ProxyConfig,
    timeout: Duration,
    #[cfg(test)]
    roots: Option<RootCertStore>,
}

impl Connector {
    pub(super) fn new(
        timeout: Duration,
        unix_socket: Option<String>,
        proxies: ProxyConfig,
    ) -> Self {
        let mut tcp = HttpConnector::new();
        tcp.enforce_http(false);
        tcp.set_connect_timeout(Some(Duration::from_secs(30)));
        tcp.set_happy_eyeballs_timeout(Some(Duration::from_millis(300)));
        tcp.set_keepalive(Some(Duration::from_secs(30)));
        tcp.set_keepalive_interval(Some(Duration::from_secs(15)));
        tcp.set_keepalive_retries(Some(9));
        tcp.set_nodelay(true);
        Self {
            tcp,
            unix_socket: unix_socket.map(Arc::from),
            proxies,
            timeout,
            #[cfg(test)]
            roots: None,
        }
    }

    pub(super) fn proxies(&self) -> &ProxyConfig {
        &self.proxies
    }

    pub(super) fn is_unix(&self) -> bool {
        self.unix_socket.is_some()
    }

    #[cfg(test)]
    pub(super) fn with_roots(mut self, roots: RootCertStore) -> Self {
        self.roots = Some(roots);
        self
    }

    async fn connect(&mut self, uri: Uri) -> io::Result<Socket> {
        let secure = uri.scheme_str() == Some("https");
        let host = uri
            .host()
            .ok_or_else(|| io::Error::other("http: no Host in request URL"))?;
        let port = uri.port_u16().unwrap_or(if secure { 443 } else { 80 });
        let proxy = self.proxies.select(&uri)?;
        let mut forward_proxy = false;
        let mut stream: Io = if let Some(path) = self.unix_socket.as_deref() {
            dial_unix(path).await.map_err(|error| {
                io::Error::new(error.kind(), format!("dial unix {path}: {error}"))
            })?
        } else if let Some(proxy) = proxy {
            let proxy_host = proxy
                .host_str()
                .ok_or_else(|| io::Error::other("missing proxy host"))?;
            let proxy_port = match proxy.scheme() {
                "http" => 80,
                "https" => 443,
                "socks5" => 1080,
                "socks5h" => proxy
                    .port()
                    .ok_or_else(|| io::Error::other("missing port for socks5h proxy"))?,
                scheme => {
                    return Err(io::Error::other(format!(
                        "unsupported proxy scheme {scheme:?}"
                    )));
                }
            };
            let dial_uri = Uri::builder()
                .scheme("http")
                .authority(format!(
                    "{proxy_host}:{}",
                    proxy.port().unwrap_or(proxy_port)
                ))
                .path_and_query("/")
                .build()
                .map_err(http_error)?;
            let tcp = self.tcp.call(dial_uri).await.map_err(http_error)?;
            let mut stream: Io = Box::new(tcp.into_inner());
            if proxy.scheme() == "https" {
                // net/http's HTTPS proxy connection uses HTTP/1 for CONNECT.
                stream = self.tls(stream, proxy_host, TlsMode::Http1).await?.0;
            }
            if matches!(proxy.scheme(), "socks5" | "socks5h") {
                socks_connect(&mut stream, proxy, host, port).await?;
            } else if secure {
                stream = proxy_connect(stream, proxy, host, port).await?;
            } else {
                forward_proxy = true;
            }
            stream
        } else {
            Box::new(
                self.tcp
                    .call(uri.clone())
                    .await
                    .map_err(http_error)?
                    .into_inner(),
            )
        };
        let mut info = Connected::new().proxy(forward_proxy);
        if secure {
            let (tls, h2) = self
                .tls(
                    stream,
                    host,
                    if self.is_unix() {
                        TlsMode::Unix
                    } else {
                        TlsMode::Network
                    },
                )
                .await?;
            stream = tls;
            if h2 {
                info = info.negotiated_h2();
            }
        }
        Ok(Socket {
            io: TokioIo::new(stream),
            info,
            used: ConnectionUsed::default(),
        })
    }

    async fn tls(&self, stream: Io, host: &str, mode: TlsMode) -> io::Result<(Io, bool)> {
        static ROOTS: LazyLock<RootCertStore> = LazyLock::new(|| {
            let mut roots = RootCertStore::empty();
            roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
            roots
        });
        let name =
            ServerName::try_from(host.trim_matches(['[', ']']).to_owned()).map_err(http_error)?;
        let default_roots = || async {
            tokio::task::spawn_blocking(|| ROOTS.clone())
                .await
                .map_err(http_error)
        };
        #[cfg(not(test))]
        let roots = default_roots().await?;
        #[cfg(test)]
        let roots = match &self.roots {
            Some(roots) => roots.clone(),
            None => default_roots().await?,
        };
        #[allow(deprecated, reason = "use the workspace ring TLS provider")]
        let provider = rustls::crypto::ring::default_provider();
        let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .map_err(http_error)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = match mode {
            TlsMode::Network => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            TlsMode::Http1 => vec![b"http/1.1".to_vec()],
            TlsMode::Unix => Vec::new(),
        };
        let handshake = TlsConnector::from(Arc::new(config)).connect(name, stream);
        let tls = if matches!(mode, TlsMode::Unix) {
            handshake.await?
        } else {
            timeout(Duration::from_secs(10), handshake)
                .await
                .map_err(|_| io::Error::other("net/http: TLS handshake timeout"))??
        };
        let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
        Ok((Box::new(tls), h2))
    }
}

#[derive(Clone, Copy)]
enum TlsMode {
    Network,
    Http1,
    Unix,
}

impl Service<Uri> for Connector {
    type Response = Socket;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Socket>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let mut connector = self.clone();
        Box::pin(async move {
            timeout(connector.timeout, connector.connect(uri))
                .await
                .map_err(|_| timed_out())?
        })
    }
}

pub(super) struct Socket {
    io: TokioIo<Io>,
    info: Connected,
    used: ConnectionUsed,
}

impl Connection for Socket {
    fn connected(&self) -> Connected {
        let info = Connected::new()
            .proxy(self.info.is_proxied())
            .extra(self.used.clone());
        if self.info.is_negotiated_h2() {
            info.negotiated_h2()
        } else {
            info
        }
    }
}

impl hyper::rt::Read for Socket {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}

impl hyper::rt::Write for Socket {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

async fn proxy_connect(stream: Io, proxy: &Url, host: &str, port: u16) -> io::Result<Io> {
    let authority = format!("{host}:{port}");
    let mut request = Request::builder()
        .method(Method::CONNECT)
        .uri(&authority)
        .header(header::HOST, &authority)
        .header(header::USER_AGENT, "Go-http-client/1.1");
    if let Some(auth) = basic_auth(proxy) {
        request = request.header(header::PROXY_AUTHORIZATION, auth);
    }
    let request = request.body(Empty::<Bytes>::new()).map_err(http_error)?;
    let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
        .title_case_headers(true)
        .handshake(TokioIo::new(stream))
        .await
        .map_err(http_error)?;
    let exchange = async {
        let mut response = sender.send_request(request).await.map_err(http_error)?;
        if response.status() != StatusCode::OK {
            let reason = response
                .extensions()
                .get::<hyper::ext::ReasonPhrase>()
                .map(|reason| String::from_utf8_lossy(reason.as_bytes()))
                .unwrap_or_else(|| {
                    response
                        .status()
                        .canonical_reason()
                        .unwrap_or_default()
                        .into()
                });
            return Err(io::Error::other(reason.into_owned()));
        }
        hyper::upgrade::on(&mut response).await.map_err(http_error)
    };
    tokio::pin!(exchange);
    let connection = connection.with_upgrades();
    tokio::pin!(connection);
    let upgraded = tokio::select! {
        result = &mut exchange => result?,
        result = &mut connection => {
            result.map_err(http_error)?;
            exchange.await?
        }
    };
    Ok(Box::new(TokioIo::new(upgraded)))
}

async fn socks_connect(stream: &mut Io, proxy: &Url, host: &str, port: u16) -> io::Result<()> {
    use percent_encoding::percent_decode_str;
    if port == 0 {
        return Err(io::Error::other("port number out of range 0"));
    }
    let auth = basic_auth(proxy).is_some();
    stream
        .write_all(if auth { &[5, 2, 0, 2] } else { &[5, 1, 0] })
        .await?;
    let mut reply = [0; 2];
    stream.read_exact(&mut reply).await?;
    match reply {
        [5, 0] => {}
        [5, 2] if auth => {
            let name: Vec<_> = percent_decode_str(proxy.username()).collect();
            let password: Vec<_> =
                percent_decode_str(proxy.password().unwrap_or_default()).collect();
            if name.is_empty() || name.len() > 255 || password.len() > 255 {
                return Err(io::Error::other("invalid username/password"));
            }
            let mut request = vec![1];
            append_socks_string(&mut request, &name)?;
            append_socks_string(&mut request, &password)?;
            stream.write_all(&request).await?;
            stream.read_exact(&mut reply).await?;
            if reply != [1, 0] {
                return Err(io::Error::other("SOCKS proxy authentication failed"));
            }
        }
        _ => {
            return Err(io::Error::other(
                "SOCKS proxy did not accept authentication method",
            ));
        }
    }
    let mut request = vec![5, 1, 0];
    match host
        .trim_matches(['[', ']'])
        .parse::<IpAddr>()
        .map(|ip| ip.to_canonical())
    {
        Ok(IpAddr::V4(ip)) => {
            request.push(1);
            request.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            request.push(4);
            request.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            request.push(3);
            append_socks_string(&mut request, host.as_bytes())?;
        }
    }
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).await?;
    let mut response = [0; 4];
    stream.read_exact(&mut response).await?;
    let address_len = match response {
        [5, 0, 0, 1] => 4,
        [5, 0, 0, 4] => 16,
        [5, 0, 0, 3] => usize::from(stream.read_u8().await?),
        _ => {
            return Err(io::Error::other(format!(
                "SOCKS proxy CONNECT failed (reply {})",
                response[1]
            )));
        }
    };
    stream
        .read_exact(&mut [0u8; 257][..address_len + 2])
        .await?;
    Ok(())
}

fn append_socks_string(packet: &mut Vec<u8>, value: &[u8]) -> io::Result<()> {
    let len =
        u8::try_from(value.len()).map_err(|_| io::Error::other("SOCKS proxy field too long"))?;
    packet.push(len);
    packet.extend_from_slice(value);
    Ok(())
}

#[cfg(unix)]
async fn dial_unix(path: &str) -> io::Result<Io> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(name) = path.strip_prefix('@') {
        #[cfg(target_os = "android")]
        use std::os::android::net::SocketAddrExt;
        #[cfg(target_os = "linux")]
        use std::os::linux::net::SocketAddrExt;
        let padded;
        let name = if let Some(name) = name.strip_prefix('@') {
            padded = {
                let mut bytes = name.as_bytes().to_vec();
                bytes.resize(107, 0);
                bytes
            };
            &padded
        } else {
            name.as_bytes()
        };
        let address = std::os::unix::net::SocketAddr::from_abstract_name(name)?;
        let address = tokio::net::unix::SocketAddr::from(address);
        return Ok(Box::new(
            tokio::net::UnixStream::connect_addr(&address).await?,
        ));
    }
    Ok(Box::new(tokio::net::UnixStream::connect(path).await?))
}

#[cfg(not(unix))]
async fn dial_unix(path: &str) -> io::Result<Io> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        format!("Unix socket endpoints are not supported on this platform: {path}"),
    ))
}
