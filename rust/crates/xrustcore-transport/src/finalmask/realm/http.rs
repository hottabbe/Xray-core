//! REALM v1 rendezvous. Each HTTP/1.1 exchange owns its driver, including
//! the long-lived SSE response. Dropping a request also drops its socket.

use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use bytes::Bytes;
use http::{HeaderValue, Method, Request, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{body::Incoming, client::conn::http1};
use hyper_util::rt::TokioIo;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Value, json};
use tokio::{task::JoinHandle, time::timeout};
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proto::TypedMessage;
use xrustcore_session::CancellationToken;

use super::{Config, InvalidMask, TransportError};
use crate::{DialContext, MemoryStreamConfig, SecurityType, raw, tls};

const LIMIT: Duration = Duration::from_secs(10);
const MAX_BODY: usize = 64 * 1024;
const MAX_EVENT: usize = 1024 * 1024;
const SEGMENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~')
    .remove(b'$')
    .remove(b'&')
    .remove(b'+')
    .remove(b':')
    .remove(b'=')
    .remove(b'@');

pub(super) struct Client {
    dest: Destination,
    memory: Arc<MemoryStreamConfig>,
    host: String,
    path: String,
    token: String,
}

pub(super) struct Registration {
    pub id: String,
    pub ttl: Duration,
}

fn bearer(token: &str) -> Result<HeaderValue, TransportError> {
    const BAD: TransportError = InvalidMask("invalid REALM bearer token");
    if token.is_empty() || token.len() > 4096 {
        return Err(BAD);
    }
    let mut value = HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| BAD)?;
    value.set_sensitive(true);
    Ok(value)
}

fn ttl(value: &Value) -> Duration {
    Duration::from_secs(
        value["ttl"]
            .as_u64()
            .filter(|&v| v > 0)
            .unwrap_or(30)
            .min(86400),
    )
}

struct Response {
    body: Incoming,
    _driver: Driver,
}

struct Driver(JoinHandle<()>);

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Client {
    pub(super) fn new(c: &Config) -> Result<Self, TransportError> {
        let secure = match c.scheme.as_str() {
            "http" => false,
            "https" => true,
            _ => return Err(InvalidMask("invalid REALM scheme")),
        };
        let port = c
            .port
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or(InvalidMask("invalid REALM port"))?;
        let addr = Address::parse_host(&c.host).map_err(|_| InvalidMask("invalid REALM host"))?;
        let host = match &addr {
            Address::Ipv6(ip) => format!("[{ip}]:{port}"),
            _ => format!("{}:{port}", c.host),
        };
        if c.id.is_empty() || c.id.len() > 4096 || HeaderValue::from_str(&host).is_err() {
            return Err(InvalidMask("invalid REALM endpoint"));
        }
        bearer(&c.token)?;
        // The Go client puts url.PathEscape(id) in url.URL.Path. URL.String
        // then escapes each literal '%' a second time.
        let id = utf8_percent_encode(&c.id, SEGMENT)
            .to_string()
            .replace('%', "%25");
        let mut memory = MemoryStreamConfig::default();
        if secure {
            memory.security_type = SecurityType::Tls;
            memory.security_settings = Some(TypedMessage::pack(
                &c.tls_config.clone().unwrap_or_default(),
            ));
        }
        Ok(Self {
            dest: Destination::new(Network::Tcp, addr, Port::new(port))?,
            memory: Arc::new(memory),
            host,
            path: format!("/v1/{id}"),
            token: c.token.clone(),
        })
    }

    async fn request(
        &self,
        method: Method,
        suffix: &str,
        token: &str,
        json: Option<Value>,
        status: u16,
    ) -> Result<Response, TransportError> {
        let ctx = DialContext::new(
            self.dest.clone(),
            self.memory.clone(),
            CancellationToken::new(),
        );
        let mut stream = raw::dial_raw(&ctx, None).await?;
        if self.memory.security_type == SecurityType::Tls {
            stream = tls::Client::standard(&ctx)
                .await?
                .connect_alpn(stream, b"http/1.1")
                .await?;
        }
        let (mut client, conn) = http1::handshake(TokioIo::new(stream))
            .await
            .map_err(io::Error::other)?;
        let driver = Driver(tokio::spawn(async move {
            let _ = conn.await;
        }));
        let mut req = Request::builder()
            .method(method)
            .uri(format!("{}{suffix}", self.path))
            .header(header::HOST, &self.host)
            .header(header::AUTHORIZATION, bearer(token)?);
        let body = if let Some(value) = json {
            req = req.header(header::CONTENT_TYPE, "application/json");
            Bytes::from(value.to_string())
        } else {
            Bytes::new()
        };
        let req = req
            .body(Full::new(body))
            .map_err(|_| InvalidMask("invalid REALM request"))?;
        let response = client.send_request(req).await.map_err(io::Error::other)?;
        if response.status().as_u16() != status {
            return Err(TransportError::HttpStatus(response.status().as_u16()));
        }
        Ok(Response {
            body: response.into_body(),
            _driver: driver,
        })
    }

    async fn post(&self, suffix: &str, token: &str, value: Value) -> Result<Value, TransportError> {
        timeout(LIMIT, async {
            let response = self
                .request(Method::POST, suffix, token, Some(value), 200)
                .await?;
            let data = Limited::new(response.body, MAX_BODY)
                .collect()
                .await
                .map_err(|_| InvalidMask("invalid REALM response body"))?
                .to_bytes();
            serde_json::from_slice(&data).map_err(|_| InvalidMask("invalid REALM response JSON"))
        })
        .await
        .map_err(|_| TransportError::TimedOut(LIMIT))?
    }

    pub(super) async fn register(
        &self,
        locals: &[SocketAddr],
    ) -> Result<Registration, TransportError> {
        let response = self
            .post("", &self.token, json!({"addresses": locals}))
            .await?;
        let id = response["session_id"]
            .as_str()
            .ok_or(InvalidMask("missing REALM session"))?;
        bearer(id)?;
        Ok(Registration {
            id: id.into(),
            ttl: ttl(&response),
        })
    }

    pub(super) async fn heartbeat(
        &self,
        sid: &str,
        changed: Option<&[SocketAddr]>,
    ) -> Result<Duration, TransportError> {
        let body = changed.map_or_else(|| json!({}), |locals| json!({"addresses": locals}));
        let response = self.post("/heartbeat", sid, body).await?;
        Ok(ttl(&response))
    }

    pub(super) async fn connect(
        &self,
        locals: &[SocketAddr],
        nonce: &str,
        obfs: &str,
    ) -> Result<Value, TransportError> {
        self.post(
            "/connect",
            &self.token,
            json!({"addresses": locals, "nonce": nonce, "obfs": obfs}),
        )
        .await
    }

    pub(super) async fn respond(
        &self,
        sid: &str,
        nonce: &str,
        locals: &[SocketAddr],
    ) -> Result<(), TransportError> {
        timeout(
            LIMIT,
            self.request(
                Method::POST,
                &format!("/connects/{nonce}"),
                sid,
                Some(json!({"addresses": locals})),
                204,
            ),
        )
        .await
        .map_err(|_| TransportError::TimedOut(LIMIT))??;
        Ok(())
    }

    pub(super) async fn deregister(&self, sid: &str) {
        let _ = timeout(
            Duration::from_secs(5),
            self.request(Method::DELETE, "", sid, None, 204),
        )
        .await;
    }

    pub(super) async fn events(&self, sid: &str) -> Result<Events, TransportError> {
        let response = timeout(LIMIT, self.request(Method::GET, "/events", sid, None, 200))
            .await
            .map_err(|_| TransportError::TimedOut(LIMIT))??;
        Ok(Events {
            response,
            frame: Bytes::new(),
        })
    }
}

pub(super) struct Events {
    response: Response,
    frame: Bytes,
}

impl Events {
    // Handle frame splits inside UTF-8/JSON and multiple events in one frame.
    pub(super) async fn next(&mut self) -> Result<Value, TransportError> {
        let mut line = Vec::new();
        let mut punch = false;
        let mut data = Vec::new();
        loop {
            if self.frame.is_empty() {
                let frame = self
                    .response
                    .body
                    .frame()
                    .await
                    .ok_or(InvalidMask("REALM event stream closed"))?
                    .map_err(io::Error::other)?;
                if let Ok(bytes) = frame.into_data() {
                    self.frame = bytes;
                }
                continue;
            }
            let n = self
                .frame
                .iter()
                .position(|&b| b == b'\n')
                .map_or(self.frame.len(), |i| i + 1);
            if line.len() + data.len() + n > MAX_EVENT {
                return Err(InvalidMask("oversized REALM event"));
            }
            line.extend_from_slice(&self.frame.split_to(n));
            if line.last() != Some(&b'\n') {
                continue;
            }
            line.pop();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            if line.is_empty() {
                if punch {
                    return serde_json::from_slice(&data)
                        .map_err(|_| InvalidMask("invalid REALM event"));
                }
                data.clear();
            } else if let Some(value) = line.strip_prefix(b"event:") {
                punch = value.strip_prefix(b" ").unwrap_or(value) == b"punch";
            } else if let Some(value) = line.strip_prefix(b"data:") {
                if !data.is_empty() {
                    data.push(b'\n');
                }
                data.extend_from_slice(value.strip_prefix(b" ").unwrap_or(value));
            }
            line.clear();
        }
    }
}
