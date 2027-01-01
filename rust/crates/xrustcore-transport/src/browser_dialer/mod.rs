//! The browser owns the upstream socket. Each task consumes one local
//! WebSocket: task JSON, acknowledgement, then payload messages.

mod server;

use std::{
    collections::BTreeMap,
    io,
    net::{Ipv6Addr, SocketAddr},
};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http::{HeaderMap, Request, header};
use serde::Serialize;
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::Message;
use xrustcore_session::CancellationToken;
use xrustcore_util::{PlatformEnv, base64::URL_SAFE_NO_PAD};

use crate::{
    BoxStream, TransportError,
    upgrade::websocket::{self, Ws},
};

const ENV_FLAG: &str = "xray.browser.dialer";
const MAX_TASK: usize = 2 * 1024 * 1024;
const MAX_PACKET: usize = 1024 * 1024; // XHTTP's existing per-write bound
const MAX_ACK: usize = 4096;
const MAX_COOKIES: usize = 3000; // Go net/http's default

pub(crate) fn authority(host: &str, port: u16, secure: bool) -> String {
    let mut host = if host.parse::<Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if port != if secure { 443 } else { 80 } {
        host.push_str(&format!(":{port}"));
    }
    host
}

pub(crate) struct BrowserDialer {
    owner: CancellationToken,
    server: Mutex<Option<server::Server>>,
}

impl BrowserDialer {
    pub(crate) fn new(owner: CancellationToken) -> Self {
        Self {
            owner,
            server: Mutex::default(),
        }
    }

    pub(crate) async fn reload(&self, env: &PlatformEnv) -> io::Result<Option<SocketAddr>> {
        let address = env.get_or(ENV_FLAG, "");
        let mut current = self.server.lock().await;
        if let Some(server) = current.as_ref()
            && server.address == address
            && !server.client.cancel.is_cancelled()
        {
            return Ok(Some(server.local));
        }
        if let Some(server) = current.as_mut() {
            server.stop().await;
            *current = None;
        }
        if address.is_empty() {
            return Ok(None);
        }
        if self.owner.is_cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let server = server::Server::start(address, self.owner.child_token()).await?;
        let local = server.local;
        *current = Some(server);
        Ok(Some(local))
    }

    pub(crate) async fn client(&self) -> Option<Client> {
        self.server
            .lock()
            .await
            .as_ref()
            .map(|server| server.client.clone())
    }

    pub(crate) async fn local_addr(&self) -> Option<SocketAddr> {
        self.server
            .lock()
            .await
            .as_ref()
            .filter(|server| !server.client.cancel.is_cancelled())
            .map(|server| server.local)
    }
}

#[derive(Clone)]
pub(crate) struct Client {
    queue: std::sync::Arc<server::Queue>,
    cancel: CancellationToken,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Task<'a, E> {
    method: &'a str,
    url: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    extra: Option<E>,
    stream_response: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    stream_request: bool,
}

#[derive(Serialize)]
struct WebSocketExtra {
    #[serde(skip_serializing_if = "String::is_empty")]
    protocol: String,
}

#[derive(Default, Serialize)]
struct HttpExtra {
    #[serde(skip_serializing_if = "String::is_empty")]
    referrer: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    headers: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    cookies: BTreeMap<String, String>,
}

impl HttpExtra {
    fn from_headers(headers: &HeaderMap) -> Option<Self> {
        if headers.is_empty() {
            return None;
        }
        let mut extra = Self::default();
        for name in headers.keys() {
            let value = String::from_utf8_lossy(headers[name].as_bytes()).into_owned();
            if *name == header::REFERER && !value.is_empty() {
                extra.referrer = value;
            } else {
                // Go http.Header canonicalizes names and Get selects the first value.
                let name = name
                    .as_str()
                    .split('-')
                    .map(|part| {
                        let mut part = part.to_owned();
                        if let Some(first) = part.get_mut(..1) {
                            first.make_ascii_uppercase();
                        }
                        part
                    })
                    .collect::<Vec<_>>()
                    .join("-");
                extra.headers.insert(name, value);
            }
        }
        let fields = headers.get_all(header::COOKIE);
        let count = fields
            .iter()
            .map(|field| field.as_bytes().iter().filter(|&&b| b == b';').count() + 1)
            .sum::<usize>();
        if count > MAX_COOKIES {
            return Some(extra);
        }
        for field in fields {
            let field = String::from_utf8_lossy(field.as_bytes());
            for entry in field.split(';') {
                let entry = entry.trim_matches([' ', '\t']);
                let (name, value) = entry.split_once('=').unwrap_or((entry, ""));
                let name = name.trim_matches([' ', '\t']);
                if name.is_empty() || header::HeaderName::from_bytes(name.as_bytes()).is_err() {
                    continue;
                }
                let value = value
                    .strip_prefix('"')
                    .and_then(|v| v.strip_suffix('"'))
                    .unwrap_or(value);
                if value
                    .bytes()
                    .all(|b| (0x20..0x7f).contains(&b) && !matches!(b, b'"' | b';' | b'\\'))
                {
                    extra.cookies.insert(name.to_owned(), value.to_owned());
                }
            }
        }
        Some(extra)
    }
}

fn browser_error(error: impl std::fmt::Display) -> TransportError {
    io::Error::other(format!("Browser dialer: {error}")).into()
}

async fn check_ok(ws: &mut Ws) -> Result<(), TransportError> {
    loop {
        let message = ws
            .next()
            .await
            .ok_or_else(|| browser_error("browser disconnected"))?
            .map_err(browser_error)?;
        let data = match message {
            Message::Text(text) => Bytes::from(text),
            Message::Binary(data) => data, // Go accepts either message type.
            Message::Ping(_) => {
                ws.flush().await.map_err(browser_error)?;
                continue;
            }
            Message::Pong(_) => continue,
            _ => return Err(browser_error("browser disconnected")),
        };
        if data.len() > MAX_ACK {
            return Err(browser_error("oversized acknowledgement"));
        }
        return if data == b"ok"[..] {
            Ok(())
        } else {
            Err(browser_error(String::from_utf8_lossy(&data)))
        };
    }
}

impl Client {
    async fn dispatch(&self, task: Task<'_, impl Serialize>) -> Result<Ws, TransportError> {
        let data = serde_json::to_string(&task).map_err(browser_error)?;
        if data.len() > MAX_TASK {
            return Err(browser_error("oversized task"));
        }
        let mut ws = loop {
            let mut ws = self.queue.take().await;
            if ws.send(Message::Text(data.clone().into())).await.is_ok() {
                break ws;
            }
        };
        // Never replay a task once it could have been delivered.
        check_ok(&mut ws).await?;
        Ok(ws)
    }

    async fn dispatch_until_reload(
        &self,
        task: Task<'_, impl Serialize>,
    ) -> Result<Ws, TransportError> {
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => Err(TransportError::Cancelled),
            result = self.dispatch(task) => result,
        }
    }

    pub(crate) async fn websocket(&self, url: &str, early: &[u8]) -> Result<Ws, TransportError> {
        self.dispatch_until_reload(Task {
            method: "WS",
            url,
            extra: Some(WebSocketExtra {
                protocol: URL_SAFE_NO_PAD.encode(early),
            }),
            stream_response: true,
            stream_request: false,
        })
        .await
    }

    pub(crate) async fn get(
        &self,
        request: Request<Bytes>,
        cancel: CancellationToken,
    ) -> Result<BoxStream, TransportError> {
        let ws = self
            .dispatch_until_reload(Task {
                method: "GET",
                url: &request.uri().to_string(),
                extra: HttpExtra::from_headers(request.headers()),
                stream_response: true,
                stream_request: false,
            })
            .await?;
        Ok(websocket::established(ws, 0, cancel))
    }

    pub(crate) async fn packet(&self, request: Request<Bytes>) -> Result<(), TransportError> {
        if request.body().len() > MAX_PACKET {
            return Err(browser_error("oversized packet"));
        }
        let mut ws = self
            .dispatch_until_reload(Task {
                method: request.method().as_str(),
                url: &request.uri().to_string(),
                extra: HttpExtra::from_headers(request.headers()),
                stream_response: false,
                stream_request: false,
            })
            .await?;
        ws.send(Message::Binary(request.into_body()))
            .await
            .map_err(browser_error)?;
        check_ok(&mut ws).await
    }

    pub(crate) async fn upload_stream(
        &self,
        request: Request<Bytes>,
        stream_response: bool,
    ) -> Result<Ws, TransportError> {
        self.dispatch_until_reload(Task {
            method: request.method().as_str(),
            url: &request.uri().to_string(),
            extra: HttpExtra::from_headers(request.headers()),
            stream_response,
            stream_request: true,
        })
        .await
    }
}
