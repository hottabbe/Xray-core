//! Public-site HTTP/2 navigation after a verified PKIX redirect. The driver
//! and all streams live in one cancellable future; no DNS or second dial.

use std::{
    collections::HashMap,
    io::{self, Read},
    sync::{LazyLock, Mutex},
    time::Duration,
};

use bytes::Bytes;
use futures_util::future::join_all;
use h2::client::SendRequest;
use http::{HeaderMap, Request, Uri, header, uri::PathAndQuery};
use regex::bytes::Regex;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::Semaphore,
    time::{Instant, sleep, sleep_until, timeout},
};
use xrustcore_session::CancellationToken;
use xrustcore_tls::RealityClientConfig;
use xrustcore_utls::ClientHelloSpec;

use crate::http_common::headers;

#[cfg(test)]
mod tests;

const BODY: usize = 256 * 1024;
const PATHS: usize = 128;
const PATH_LEN: usize = 2048;
const COOKIE: usize = 8192;
const REQUEST: Duration = Duration::from_secs(5);
const LIFETIME: Duration = Duration::from_secs(30);
static SLOTS: Semaphore = Semaphore::const_new(16);
static HREF: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"href="([/h][^"\n]*)""#).unwrap());

// common/crypto.RandBetween: reversed endpoints are allowed, upper bound
// excluded unless both endpoints are equal. Bound before narrowing.
#[derive(Clone, Copy)]
struct Ranges([i64; 10]);

impl Ranges {
    fn sample(self, index: usize, cap: usize) -> usize {
        let [a, b] = [self.0[index], self.0[index + 1]].map(|v| v.clamp(0, cap as i64) as usize);
        if a == b {
            a
        } else {
            fastrand::usize(a.min(b)..a.max(b))
        }
    }

    fn delay(self, index: usize) -> Duration {
        Duration::from_millis(self.sample(index, 30_000) as u64)
    }
}

fn navigation_headers(spec: ClientHelloSpec) -> HeaderMap {
    let browser = match spec {
        ClientHelloSpec::Firefox148 => "firefox",
        ClientHelloSpec::Safari26_3 => "safari",
        _ => "chrome",
    };
    // Share UA, hints and language with the other Xray HTTP carriers.
    let mut defaults = HashMap::from([("User-Agent".into(), browser.into())]);
    headers::defaults(&mut defaults, headers::Profile::Fetch);
    let mut builder = Request::get("/");
    for (name, value) in defaults {
        if matches!(name.as_str(), "User-Agent" | "Accept-Language" | "DNT")
            || name.starts_with("Sec-CH-")
        {
            builder = builder.header(name, value);
        }
    }
    if browser == "chrome" {
        builder = builder.header(header::CACHE_CONTROL, "max-age=0")
            .header(header::ACCEPT, "text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7");
    } else {
        builder = builder.header(
            header::ACCEPT,
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        );
    }
    if browser != "safari" {
        builder = builder
            .header("sec-fetch-user", "?1")
            .header("upgrade-insecure-requests", "1");
    }
    builder
        .header("sec-fetch-site", "none")
        .header("sec-fetch-mode", "navigate")
        .header("sec-fetch-dest", "document")
        .header("priority", "u=0, i")
        .header(header::ACCEPT_ENCODING, "gzip")
        .body(())
        .expect("static navigation headers")
        .into_parts()
        .0
        .headers
}

struct Site {
    origin: String,
    first: Uri,
    paths: Mutex<Vec<Uri>>,
    headers: HeaderMap,
    ranges: Ranges,
}

impl Site {
    fn new(config: &RealityClientConfig, spec: ClientHelloSpec) -> Option<Self> {
        let name = &config.server_name;
        let origin = if name.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("https://[{name}]")
        } else {
            format!("https://{name}")
        };
        let first = site_uri(&origin, &config.spider_x)?;
        Some(Self {
            origin,
            paths: Mutex::new(vec![first.clone()]),
            first,
            headers: navigation_headers(spec),
            ranges: Ranges(config.spider_y),
        })
    }

    fn discover(&self, body: &[u8]) {
        let mut paths = self.paths.lock().unwrap_or_else(|e| e.into_inner());
        for link in HREF.captures_iter(body).take(PATHS * 4) {
            if paths.len() >= PATHS {
                break;
            }
            if let Ok(url) = std::str::from_utf8(&link[1]) {
                let path = url.strip_prefix(&self.origin).unwrap_or(url);
                if !path.contains('.')
                    && let Some(uri) = site_uri(&self.origin, path)
                    && !paths.contains(&uri)
                {
                    paths.push(uri);
                }
            }
        }
    }

    fn next(&self) -> Uri {
        let paths = self.paths.lock().unwrap_or_else(|e| e.into_inner());
        // Go samples the full map on every visit, including the last URL.
        paths[fastrand::usize(..paths.len())].clone()
    }

    async fn visit(&self, sender: &SendRequest<Bytes>, first: bool) -> io::Result<()> {
        let mut url = self.first.clone();
        let mut cookie = String::new();
        let count = if first { 1 } else { self.ranges.sample(4, 16) };
        for _ in 0..count {
            let mut req = Request::new(());
            *req.version_mut() = http::Version::HTTP_2;
            req.headers_mut().clone_from(&self.headers);
            if !first {
                req.headers_mut().insert(
                    header::REFERER,
                    url.to_string().parse().map_err(io::Error::other)?,
                );
                url = self.next();
            }
            *req.uri_mut() = url.clone();
            // Go reuses the request within one worker and AddCookie appends.
            if !cookie.is_empty() {
                cookie.push_str("; ");
            }
            cookie.push_str("padding=");
            cookie.extend(std::iter::repeat_n('0', self.ranges.sample(0, 4096)));
            if cookie.len() > COOKIE {
                break;
            }
            req.headers_mut()
                .insert(header::COOKIE, cookie.parse().map_err(io::Error::other)?);
            let body = timeout(REQUEST, fetch(sender.clone(), req))
                .await
                .map_err(|_| io::ErrorKind::TimedOut)??;
            self.discover(&body);
            if !first {
                sleep(self.ranges.delay(6)).await;
            }
        }
        Ok(())
    }

    async fn run(self, io: impl AsyncRead + AsyncWrite + Unpin) -> io::Result<()> {
        let (sender, connection) = h2::client::Builder::new()
            .enable_push(false)
            .max_header_list_size(32 * 1024)
            .handshake(io)
            .await
            .map_err(io::Error::other)?;
        let visits = async {
            self.visit(&sender, true).await?;
            let workers = self.ranges.sample(2, 8);
            for result in join_all((0..workers).map(|_| self.visit(&sender, false))).await {
                result?;
            }
            Ok(())
        };
        tokio::select! {
            result = connection => result.map_err(io::Error::other),
            result = visits => result,
        }
    }
}

fn site_uri(origin: &str, path: &str) -> Option<Uri> {
    if path.len() > PATH_LEN
        || !path.starts_with('/')
        || path.starts_with("//")
        || path.contains('\\')
    {
        return None;
    }
    let path: PathAndQuery = path.parse().ok()?;
    format!("{origin}{path}").parse().ok()
}

async fn fetch(sender: SendRequest<Bytes>, req: Request<()>) -> io::Result<Vec<u8>> {
    let mut sender = sender.ready().await.map_err(io::Error::other)?;
    let (response, _) = sender.send_request(req, true).map_err(io::Error::other)?;
    let response = response.await.map_err(io::Error::other)?;
    let gzip = response
        .headers()
        .get(header::CONTENT_ENCODING)
        .is_some_and(|h| h == "gzip");
    let mut stream = response.into_body();
    let mut body = Vec::new();
    while let Some(chunk) = stream.data().await {
        let chunk = chunk.map_err(io::Error::other)?;
        if body.len() + chunk.len() > BODY {
            return Err(io::Error::other("REALITY spider response too large"));
        }
        body.extend_from_slice(&chunk);
        stream
            .flow_control()
            .release_capacity(chunk.len())
            .map_err(io::Error::other)?;
    }
    if gzip {
        let mut plain = Vec::new();
        flate2::read::GzDecoder::new(body.as_slice())
            .take(BODY as u64)
            .read_to_end(&mut plain)?;
        body = plain;
    }
    Ok(body)
}

pub(super) async fn navigate(
    io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    config: &RealityClientConfig,
    spec: ClientHelloSpec,
    cancel: &CancellationToken,
) {
    let deadline = Instant::now() + Ranges(config.spider_y).delay(8);
    let site = Site::new(config, spec);
    let token = cancel.clone();
    let mut navigation = Box::pin(async move {
        let (Some(site), Ok(_slot)) = (site, SLOTS.try_acquire()) else {
            return;
        };
        tokio::select! {
            biased;
            () = token.cancelled() => (),
            result = timeout(LIFETIME, site.run(io)) => match result {
                Ok(Ok(())) => (),
                Ok(Err(err)) => tracing::debug!(kind = ?err.kind(), "REALITY spider stopped"),
                Err(_) => tracing::debug!("REALITY spider lifetime expired"),
            }
        }
    });
    // While the dial is outstanding, dropping it (including on timeout)
    // drops all I/O. Only a normal SpiderY return may leave navigation running.
    tokio::select! {
        biased;
        () = cancel.cancelled() => (),
        () = &mut navigation => tokio::select! {
            () = cancel.cancelled() => (),
            () = sleep_until(deadline) => (),
        },
        () = sleep_until(deadline) => { tokio::spawn(navigation); }
    }
}
