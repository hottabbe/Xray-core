use std::{
    io::{self, Read, Write},
    path::PathBuf,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use flate2::read::MultiGzDecoder;
use futures_util::future::Either;
use http::{Request, Response, header};
use http_body_util::{BodyExt, Empty};
use hyper::{
    body::{Bytes, Incoming},
    client::conn::{http1, http2},
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    time::Sleep,
};
use tokio_rustls::TlsConnector;
use tokio_util::io::SyncIoBridge;
use url::{Position, Url};
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proxy::{BoxStream, Connector};
use xrustcore_util::{
    browser::{HeaderTarget, HeaderVariant, try_default_headers},
    input::{GEODATA_LIMIT, GEODATA_LUA_GUARD},
};

use super::transaction::{Stage, temp_file};
use crate::{SettingsResult, dispatch::RoutedConnector};

const IDLE: Duration = Duration::from_secs(30);
const MAX: u64 = GEODATA_LIMIT as u64;
const TOO_LARGE: &str = "geodata download exceeds 256 MiB";
// Ignored by the protobuf list decoder, rejected by Lua at the first byte.
const LUA_GUARD: &[u8] = GEODATA_LUA_GUARD;

pub(super) fn client() -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    if roots.is_empty() {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    with_roots(roots)
}

pub(super) fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    #[allow(
        deprecated,
        reason = "use the workspace ring provider without process-global defaults"
    )]
    Arc::new(rustls::crypto::ring::default_provider())
}

pub(super) fn with_roots(roots: RootCertStore) -> TlsConnector {
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("ring TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(config))
}

// Time out a pending read, including the TLS handshake and partial headers.
// A total request deadline would incorrectly kill long, active downloads.
struct Idle {
    stream: BoxStream,
    timeout: Option<Pin<Box<Sleep>>>,
}

impl AsyncRead for Idle {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.stream).poll_read(cx, buf) {
            Poll::Ready(result) => {
                self.timeout = None;
                Poll::Ready(result)
            }
            Poll::Pending => {
                let timer = self
                    .timeout
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(IDLE)));
                std::task::ready!(timer.as_mut().poll(cx));
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "connection idle timeout",
                )))
            }
        }
    }
}

impl AsyncWrite for Idle {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

struct Headers(http::HeaderMap);

impl HeaderTarget for Headers {
    fn header(&self, name: &str) -> Option<&str> {
        self.0.get(name)?.to_str().ok()
    }
    fn has_header(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }
    fn set_header(&mut self, name: &str, value: &str) {
        self.0.insert(
            name.parse::<header::HeaderName>().expect("browser header"),
            value.parse().expect("browser value"),
        );
    }
    fn remove_header(&mut self, name: &str) {
        self.0.remove(name);
    }
}

fn redirect(url: &Url, location: &str, count: usize) -> SettingsResult<Url> {
    let next = url.join(location)?;
    if next.scheme() != "https" {
        return Err(format!("redirected to non-https URL: {next}").into());
    }
    if count >= 20 {
        return Err("stopped after 20 redirects".into());
    }
    Ok(next)
}

async fn consume(
    mut response: Response<Incoming>,
    url: &Url,
    count: usize,
    output: &mut tokio::io::DuplexStream,
) -> SettingsResult<Option<Url>> {
    let status = response.status().as_u16();
    if matches!(status, 301 | 302 | 303 | 307 | 308)
        && let Some(location) = response
            .headers()
            .get(header::LOCATION)
            .filter(|v| !v.is_empty())
    {
        return Ok(Some(redirect(url, location.to_str()?, count)?));
    }
    if !response.status().is_success() {
        return Err(format!("unexpected status code: {status}").into());
    }
    check_length(response.headers())?;
    while let Some(frame) = response.body_mut().frame().await {
        if let Ok(bytes) = frame?.into_data() {
            output.write_all(&bytes).await?;
        }
    }
    Ok(None)
}

fn check_length(headers: &http::HeaderMap) -> SettingsResult<()> {
    if let Some(length) = headers.get(header::CONTENT_LENGTH)
        && length.to_str()?.parse::<u64>()? > MAX
    {
        return Err(TOO_LARGE.into());
    }
    Ok(())
}

async fn fetch(
    connector: &RoutedConnector,
    outbound: &str,
    tls: &TlsConnector,
    mut url: Url,
    mut output: tokio::io::DuplexStream,
) -> SettingsResult<()> {
    for count in 1.. {
        let host = url
            .host_str()
            .ok_or("missing host")?
            .trim_matches(['[', ']']);
        let dest = Destination::new(
            Network::Tcp,
            Address::parse_host(host)?,
            Port::new(url.port().unwrap_or(443)),
        )?;
        let stream = if outbound.is_empty() {
            connector.connect(dest).await
        } else {
            connector
                .dispatcher
                .connect_tagged_by_name(
                    outbound,
                    dest,
                    connector.logger.clone(),
                    connector.cancel.clone(),
                )
                .await
        }
        .map_err(|error| format!("cannot dial remote address {host}: {error}"))?;
        let stream = tls
            .connect(
                ServerName::try_from(host.to_owned())?,
                Idle {
                    stream,
                    timeout: None,
                },
            )
            .await?;
        let h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
        let io = TokioIo::new(stream);
        let authority = &url[Position::BeforeHost..Position::AfterPort];
        let path = &url[Position::BeforePath..Position::AfterQuery];
        let mut headers = Headers(http::HeaderMap::new());
        try_default_headers(&mut headers, HeaderVariant::Nav);
        let mut req = Request::get(if h2 {
            format!("https://{authority}{path}")
        } else {
            path.to_owned()
        })
        .body(Empty::<Bytes>::new())?;
        *req.headers_mut() = headers.0;
        req.headers_mut().insert(header::HOST, authority.parse()?);
        let (response, connection) = if h2 {
            let (mut client, conn) = http2::Builder::new(TokioExecutor::new())
                // Go common/http2 Chromium defaults.
                .header_table_size(65536)
                .initial_stream_window_size(6291456)
                .initial_connection_window_size(15728640)
                .max_header_list_size(262144)
                .handshake(io)
                .await?;
            (Either::Left(client.send_request(req)), Either::Left(conn))
        } else {
            let (mut client, conn) = http1::handshake(io).await?;
            (Either::Right(client.send_request(req)), Either::Right(conn))
        };
        let next = {
            let exchange = async { consume(response.await?, &url, count, &mut output).await };
            tokio::pin!(exchange);
            tokio::select! {
                result = &mut exchange => result?,
                result = connection => { result?; exchange.await? },
            }
        };
        match next {
            Some(next) => url = next,
            None => return Ok(()),
        }
    }
    unreachable!()
}

fn copy_body(mut input: impl Read, mut output: impl Write, limit: u64) -> SettingsResult<()> {
    let mut prefix = Vec::new();
    input.by_ref().take(2).read_to_end(&mut prefix)?;
    let gzip = prefix == [0x1f, 0x8b];
    let body = prefix.as_slice().chain(input);
    output.write_all(LUA_GUARD)?;
    let n = if gzip {
        io::copy(&mut MultiGzDecoder::new(body).take(limit + 1), &mut output)?
    } else {
        io::copy(&mut body.take(limit + 1), &mut output)?
    };
    if n > limit {
        return Err(TOO_LARGE.into());
    }
    if n == 0 {
        return Err("empty response body".into());
    }
    output.flush()?;
    Ok(())
}

pub(super) async fn stage(
    connector: &RoutedConnector,
    outbound: &str,
    tls: &TlsConnector,
    url: Url,
    target: PathBuf,
) -> SettingsResult<Stage> {
    // Bound buffering and keep inflation and file IO off the async executor.
    let (writer, reader) = tokio::io::duplex(64 * 1024);
    let reader = SyncIoBridge::new(reader);
    let mut worker = tokio::task::spawn_blocking(move || -> SettingsResult<Stage> {
        let mut temp = temp_file(&target, ".tmp")?;
        copy_body(reader, &mut temp, MAX)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            temp.as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o644))?;
        }
        Ok(Stage {
            target,
            temp: temp.into_temp_path(),
        })
    });
    let fetched = tokio::select! {
        biased;
        _ = connector.cancel.cancelled() => Err("geodata download cancelled".into()),
        result = fetch(connector, outbound, tls, url, writer) => result,
        // A bad gzip stream, full disk or size violation can be detected
        // before the peer sends EOF. Drop the connection immediately.
        result = &mut worker => return result?,
    };
    let staged = worker.await?;
    // A decoder/size error closes the pipe before the HTTP body ends.
    if let Err(error) = fetched
        && (staged.is_ok()
            || error
                .downcast_ref::<io::Error>()
                .is_none_or(|e| e.kind() != io::ErrorKind::BrokenPipe))
    {
        return Err(error);
    }
    staged
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use xrustcore_geodata::GeoSiteDb;

    #[test]
    fn limits_gzip_and_lua_guard() {
        let data = b"\x0a\x03\x0a\x01A";
        for raw in [
            data.to_vec(),
            [LUA_GUARD, data].concat(),
            b"function HandleRoute() end".to_vec(),
        ] {
            for input in [raw.clone(), super::super::tests::gzip(&raw)] {
                let mut out = Vec::new();
                copy_body(&input[..], &mut out, raw.len() as u64).unwrap();
                assert_eq!(out, [LUA_GUARD, &raw].concat());
                if raw.ends_with(data) {
                    assert!(GeoSiteDb::from_bytes(&out).unwrap().get("A").is_some());
                }
                assert_eq!(
                    copy_body(&input[..], io::sink(), 3)
                        .unwrap_err()
                        .to_string(),
                    TOO_LARGE
                );
            }
        }
        for input in [vec![], super::super::tests::gzip(&[])] {
            assert_eq!(
                copy_body(&input[..], io::sink(), MAX)
                    .unwrap_err()
                    .to_string(),
                "empty response body"
            );
        }
        assert!(copy_body(&b"\x1f\x8bgarbage"[..], io::sink(), MAX).is_err());
        let mut headers = http::HeaderMap::new();
        headers.insert(header::CONTENT_LENGTH, MAX.into());
        check_length(&headers).unwrap();
        headers.insert(header::CONTENT_LENGTH, (MAX + 1).into());
        assert_eq!(check_length(&headers).unwrap_err().to_string(), TOO_LARGE);
    }

    #[test]
    fn redirects() {
        let url = Url::parse("https://example.test/a").unwrap();
        assert_eq!(
            redirect(&url, "/b", 19).unwrap().as_str(),
            "https://example.test/b"
        );
        assert_eq!(
            redirect(&url, "/b", 20).unwrap_err().to_string(),
            "stopped after 20 redirects"
        );
        assert_eq!(
            redirect(&url, "http://example.test/b", 1)
                .unwrap_err()
                .to_string(),
            "redirected to non-https URL: http://example.test/b"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_read_times_out() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (_peer, _) = listener.accept().await.unwrap();
        let mut idle = Idle {
            stream: Box::new(stream),
            timeout: None,
        };
        let start = tokio::time::Instant::now();
        assert_eq!(
            idle.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(start.elapsed(), IDLE);
    }
}
