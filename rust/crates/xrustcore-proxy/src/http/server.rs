//! Asynchronous HTTP/1.x CONNECT and plain HTTP proxy server.
//!
//! Plain HTTP requests are forwarded over one upstream connection per request
//! and support HTTP/1.1 keep-alive (including sequential/pipelined requests),
//! HTTP/1.0 close/keep-alive rules, Content-Length and streaming chunked
//! bodies. CONNECT creates a single bidirectional tunnel.

mod body;

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};

use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
    copy_bidirectional, join, split,
};
use xrustcore_net::Destination;
use xrustcore_transport::PrefixedStream;

use super::{
    HTTP_DEFAULT_PORT, Headers, HttpError, HttpRequest, HttpResponse, HttpVersion,
    MAX_HEADER_BYTES, MAX_REQUEST_LINE_LEN, MAX_STATUS_LINE_LEN, RequestTarget, constant_time_eq,
    decode_request, decode_response, encode_request, encode_response, parse_basic_authorization,
};
use crate::{
    BoxStream, Connector, DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_RELAY_TIMEOUT, ProxyError, timed,
};
use body::{Framing, RelayError, copy_request_body, copy_response_body, read_framing};

const MAX_INFORMATIONAL: usize = 8;

#[derive(Clone)]
pub struct HttpServerConfig {
    /// With an empty map, authentication is not required.
    pub accounts: HashMap<String, String>,
    pub user_level: u32,
    /// Allow origin-form requests using the Host header as the destination.
    pub allow_transparent: bool,
    /// Budget for each client request head. Dial and initial proxy replies each
    /// get a separate budget of the same duration.
    pub handshake_timeout: Duration,
    /// Maximum total time for a connected tunnel or one plain HTTP exchange.
    pub relay_timeout: Duration,
    /// Optional maximum request body size in bytes. Request bodies are always
    /// streamed and never buffered in full; this limit rejects oversized
    /// uploads (Content-Length before dial, chunked while streaming) with 413.
    pub max_request_body_bytes: Option<u64>,
}

impl Default for HttpServerConfig {
    fn default() -> Self {
        Self {
            accounts: HashMap::new(),
            user_level: 0,
            allow_transparent: false,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            relay_timeout: DEFAULT_RELAY_TIMEOUT,
            max_request_body_bytes: None,
        }
    }
}

/// Handles one client connection.
///
/// CONNECT creates one tunnel and closes after it. Plain HTTP supports
/// multiple requests on the same connection according to HTTP/1.1/1.0
/// keep-alive rules and `Connection`/`Proxy-Connection` headers. Drop the
/// future to cancel the session and close both streams.
pub async fn handle_http<S, C>(
    stream: S,
    connector: Arc<C>,
    config: &HttpServerConfig,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    C: Connector + ?Sized,
{
    let (read_half, write_half) = split(stream);
    let mut reader = BufReader::new(read_half);
    let mut writer = write_half;
    let mut request_head = HeadBuffer::new(MAX_REQUEST_LINE_LEN + 2 + MAX_HEADER_BYTES);

    loop {
        let parsed: Result<Option<HttpRequest>, ProxyError> =
            timed(config.handshake_timeout, "HTTP request head", async {
                let Some(head) = request_head.read(&mut reader).await? else {
                    return Ok(None);
                };
                let (request, _) = decode_request(&head)?;
                Ok(Some(request))
            })
            .await;
        let request = match parsed {
            Ok(Some(request)) => request,
            Ok(None) => return Ok(()),
            Err(error) => {
                let response = error_response(&error);
                timed(
                    config.handshake_timeout,
                    "HTTP reply",
                    reject(&mut writer, response),
                )
                .await?;
                return Err(error);
            }
        };

        let (action, username) = match prepare_request(request, config) {
            Ok(action) => action,
            Err(failure) => {
                let PrepareFailure { error, recoverable } = failure;
                if recoverable && can_keep_alive_after_error(&error) {
                    let mut response = error_response(&error);
                    response.headers.set("Content-Length", "0");
                    set_keep_alive_headers(&mut response);
                    timed(
                        config.handshake_timeout,
                        "HTTP reply",
                        write_response(&mut writer, &response),
                    )
                    .await?;
                    continue;
                }
                let response = error_response(&error);
                timed(
                    config.handshake_timeout,
                    "HTTP reply",
                    reject(&mut writer, response),
                )
                .await?;
                return Err(error);
            }
        };

        let session = connector.authenticated_request(username.as_deref(), config.user_level);
        match action {
            RequestAction::Connect { dest } => {
                if let Some(session) = session {
                    return handle_connect(reader, writer, session.as_ref(), config, dest).await;
                }
                return handle_connect(reader, writer, connector.as_ref(), config, dest).await;
            }
            RequestAction::Plain(plain) => {
                if let Some(limit) = config.max_request_body_bytes
                    && let Framing::Length(length) = &plain.framing
                    && *length > limit
                {
                    timed(
                        config.handshake_timeout,
                        "HTTP reply",
                        reject(&mut writer, payload_too_large()),
                    )
                    .await?;
                    return Err(ProxyError::InvalidMessage("HTTP request body too large"));
                }
                let keep_alive_requested = plain.keep_alive;
                let dial = timed(config.handshake_timeout, "dial", async {
                    let dest = plain.dest.clone();
                    match &session {
                        Some(session) => session.connect_http(dest).await,
                        None => connector.connect_http(dest).await,
                    }
                })
                .await;
                let target = match dial {
                    Ok(target) => target,
                    Err(error) => {
                        if keep_alive_requested && plain.framing.is_empty() {
                            let mut response =
                                HttpResponse::new(HttpVersion::Http11, 502, "Bad Gateway");
                            response.headers.set("Content-Length", "0");
                            set_keep_alive_headers(&mut response);
                            timed(
                                config.handshake_timeout,
                                "HTTP reply",
                                write_response(&mut writer, &response),
                            )
                            .await?;
                            continue;
                        }
                        let response = HttpResponse::new(HttpVersion::Http11, 502, "Bad Gateway");
                        timed(
                            config.handshake_timeout,
                            "HTTP reply",
                            reject(&mut writer, response),
                        )
                        .await?;
                        return Err(error);
                    }
                };
                let outcome = timed(
                    config.relay_timeout,
                    "relay",
                    forward_http(&mut reader, &mut writer, target, plain, config),
                )
                .await;
                match outcome {
                    Ok(reusable) => {
                        if reusable && keep_alive_requested {
                            continue;
                        }
                        let _ = writer.shutdown().await;
                        return Ok(());
                    }
                    Err(error) => return Err(error),
                }
            }
        }
    }
}

struct PlainRequest {
    dest: Destination,
    head: Vec<u8>,
    framing: Framing,
    keep_alive: bool,
    version: HttpVersion,
}

enum RequestAction {
    Connect { dest: Destination },
    Plain(PlainRequest),
}

struct PrepareFailure {
    error: ProxyError,
    recoverable: bool,
}

impl PrepareFailure {
    fn fatal(error: impl Into<ProxyError>) -> Self {
        Self {
            error: error.into(),
            recoverable: false,
        }
    }
}

fn prepare_request(
    mut request: HttpRequest,
    config: &HttpServerConfig,
) -> Result<(RequestAction, Option<String>), PrepareFailure> {
    let is_connect = request.is_connect();
    let keep_alive = !is_connect && request_wants_keep_alive(&request);
    let body_empty_hint = request_has_no_body(&request);

    let username = if !config.accounts.is_empty() {
        let authorization = request.headers.get_all("Proxy-Authorization");
        let credentials = match authorization.as_slice() {
            [value] => parse_basic_authorization(value).ok(),
            _ => None,
        };
        let Some(credentials) = credentials.filter(|auth| {
            config.accounts.get(&auth.username).is_some_and(|password| {
                constant_time_eq(auth.password.as_bytes(), password.as_bytes())
            })
        }) else {
            return Err(PrepareFailure {
                error: ProxyError::Authentication,
                recoverable: keep_alive && body_empty_hint,
            });
        };
        Some(credentials.username)
    } else {
        None
    };

    let dest = request
        .destination(HTTP_DEFAULT_PORT)
        .map_err(PrepareFailure::fatal)?;
    if dest.port.get() == 0 {
        return Err(PrepareFailure::fatal(ProxyError::InvalidMessage(
            "zero HTTP destination port",
        )));
    }
    let framing = read_framing(&request.headers).map_err(PrepareFailure::fatal)?;
    if is_connect {
        if !framing.is_empty() {
            return Err(PrepareFailure::fatal(ProxyError::InvalidMessage(
                "CONNECT request body",
            )));
        }
        return Ok((RequestAction::Connect { dest }, username));
    }
    if !matches!(request.method.as_str(), "GET" | "POST") {
        return Err(PrepareFailure {
            error: ProxyError::MethodNotAllowed,
            recoverable: keep_alive && framing.is_empty(),
        });
    }
    if request.version == HttpVersion::Http10 && matches!(framing, Framing::Chunked) {
        return Err(PrepareFailure::fatal(ProxyError::InvalidMessage(
            "chunked HTTP/1.0 request",
        )));
    }
    if request.headers.contains("Expect") {
        let expectations = request.headers.get_all("Expect");
        if !expectations
            .iter()
            .all(|value| value.trim().eq_ignore_ascii_case("100-continue"))
        {
            return Err(PrepareFailure::fatal(ProxyError::Unsupported(
                "HTTP expectations",
            )));
        }
    }
    let (path, authority) = match &request.target {
        RequestTarget::Absolute {
            address,
            port,
            path,
            ..
        } => {
            let authority =
                super::request::format_authority(address, *port).map_err(PrepareFailure::fatal)?;
            (path.clone(), authority)
        }
        RequestTarget::Origin(path) if config.allow_transparent && path.starts_with('/') => {
            let host = request
                .headers
                .get("Host")
                .ok_or_else(|| PrepareFailure::fatal(HttpError::MissingHost))?;
            (path.clone(), host.to_owned())
        }
        _ => {
            return Err(PrepareFailure::fatal(HttpError::InvalidRequestTarget));
        }
    };

    request.target = RequestTarget::Origin(path);
    strip_hop_headers(&mut request.headers);
    request.headers.set("Host", authority);
    match &framing {
        Framing::Length(length) => request.headers.set("Content-Length", length.to_string()),
        Framing::Chunked => request.headers.set("Transfer-Encoding", "chunked"),
        Framing::Unspecified => {}
    }
    request.headers.set("Connection", "close");
    let version = request.version;
    let mut head = Vec::new();
    encode_request(&request, &mut head).map_err(PrepareFailure::fatal)?;
    Ok((
        RequestAction::Plain(PlainRequest {
            dest,
            head,
            framing,
            keep_alive,
            version,
        }),
        username,
    ))
}

fn header_has_token(headers: &Headers, name: &str, token: &str) -> bool {
    headers
        .get_all(name)
        .into_iter()
        .flat_map(|value| value.split(','))
        .any(|part| part.trim().eq_ignore_ascii_case(token))
}

fn request_wants_keep_alive(request: &HttpRequest) -> bool {
    if header_has_token(&request.headers, "Connection", "close")
        || header_has_token(&request.headers, "Proxy-Connection", "close")
    {
        return false;
    }
    match request.version {
        HttpVersion::Http11 => true,
        HttpVersion::Http10 => {
            header_has_token(&request.headers, "Connection", "keep-alive")
                || header_has_token(&request.headers, "Proxy-Connection", "keep-alive")
        }
    }
}

fn request_has_no_body(request: &HttpRequest) -> bool {
    if request.headers.contains("Transfer-Encoding") {
        return false;
    }
    match request.headers.get_all("Content-Length").as_slice() {
        [] => true,
        [value] => value.trim() == "0",
        _ => false,
    }
}

fn can_keep_alive_after_error(error: &ProxyError) -> bool {
    matches!(
        error,
        ProxyError::Authentication | ProxyError::MethodNotAllowed
    )
}

fn error_response(error: &ProxyError) -> HttpResponse {
    match error {
        ProxyError::Authentication => HttpResponse::proxy_auth_required(),
        ProxyError::MethodNotAllowed => HttpResponse::method_not_allowed("CONNECT, GET, POST"),
        ProxyError::Unsupported(_) | ProxyError::Http(HttpError::UnsupportedScheme(_)) => {
            HttpResponse::not_implemented()
        }
        ProxyError::Timeout(_) => HttpResponse::new(HttpVersion::Http11, 408, "Request Timeout"),
        _ => HttpResponse::bad_request(),
    }
}

fn payload_too_large() -> HttpResponse {
    let mut response = HttpResponse::new(HttpVersion::Http11, 413, "Content Too Large");
    response.headers.set("Content-Length", "0");
    response
}

async fn handle_connect<R, W, C>(
    mut reader: BufReader<R>,
    mut writer: W,
    connector: &C,
    config: &HttpServerConfig,
    dest: Destination,
) -> Result<(), ProxyError>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin,
    C: Connector + ?Sized,
{
    let early_reply = connector.inspects_payload();
    if early_reply {
        timed(
            config.handshake_timeout,
            "HTTP reply",
            write_response(&mut writer, &HttpResponse::connect_established()),
        )
        .await?;
    }
    let mut prefix = Vec::new();
    let dial = timed(
        config.handshake_timeout,
        "dial",
        connector.connect_with_payload(dest, &mut reader, &mut prefix),
    )
    .await;
    let mut target = match dial {
        Ok(target) => target,
        Err(error) if early_reply => return Err(error),
        Err(error) => {
            let response = HttpResponse::new(HttpVersion::Http11, 502, "Bad Gateway");
            timed(
                config.handshake_timeout,
                "HTTP reply",
                reject(&mut writer, response),
            )
            .await?;
            return Err(error);
        }
    };
    if !early_reply {
        timed(
            config.handshake_timeout,
            "HTTP reply",
            write_response(&mut writer, &HttpResponse::connect_established()),
        )
        .await?;
    }
    let mut replay = prefix;
    replay.extend_from_slice(reader.buffer());
    let read_half = reader.into_inner();
    let mut client = PrefixedStream::new(replay, join(read_half, writer));
    timed(config.relay_timeout, "relay", async {
        copy_bidirectional(&mut client, &mut target).await?;
        Ok(())
    })
    .await
}

async fn forward_http<R, W>(
    client_reader: &mut R,
    client_writer: &mut W,
    mut target: BoxStream,
    request: PlainRequest,
    config: &HttpServerConfig,
) -> Result<bool, ProxyError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let send_head = async {
        target.write_all(&request.head).await?;
        target.flush().await
    };
    if let Err(error) = send_head.await {
        reject(client_writer, HttpResponse::service_unavailable()).await?;
        return Err(error.into());
    }

    let (target_read, mut target_write) = split(target);
    let mut target_reader = BufReader::new(target_read);
    let keep_alive_requested = request.keep_alive;
    let client_version = request.version;
    let upload = copy_request_body(
        client_reader,
        &mut target_write,
        &request.framing,
        config.max_request_body_bytes,
    );
    tokio::pin!(upload);
    let mut upload_done = false;
    let mut response_started = false;
    let mut informational_count = 0usize;
    let mut upstream_head = HeadBuffer::new(MAX_STATUS_LINE_LEN + 2 + MAX_HEADER_BYTES);

    let (mut response, response_framing) = loop {
        if upload_done {
            match read_response_head(&mut upstream_head, &mut target_reader).await {
                Ok(ResponseHead::Informational(response)) => {
                    if informational_count >= MAX_INFORMATIONAL {
                        let error = ProxyError::InvalidMessage("too many informational responses");
                        reject(client_writer, HttpResponse::service_unavailable()).await?;
                        return Err(error);
                    }
                    let mut response = response;
                    strip_hop_headers(&mut response.headers);
                    write_response(client_writer, &response).await?;
                    response_started = true;
                    informational_count += 1;
                }
                Ok(ResponseHead::Final(response, framing)) => break (response, framing),
                Err(error) => {
                    reject(client_writer, HttpResponse::service_unavailable()).await?;
                    return Err(error);
                }
            }
        } else {
            tokio::select! {
                result = &mut upload => {
                    upload_done = true;
                    if let Err(error) = result {
                        return Err(
                            upload_error(client_writer, error, response_started).await,
                        );
                    }
                }
                result = read_response_head(&mut upstream_head, &mut target_reader) => {
                    match result {
                        Ok(ResponseHead::Informational(response)) => {
                            if informational_count >= MAX_INFORMATIONAL {
                                let error = ProxyError::InvalidMessage(
                                    "too many informational responses",
                                );
                                reject(client_writer, HttpResponse::service_unavailable()).await?;
                                return Err(error);
                            }
                            let mut response = response;
                            strip_hop_headers(&mut response.headers);
                            write_response(client_writer, &response).await?;
                            response_started = true;
                            informational_count += 1;
                        }
                        Ok(ResponseHead::Final(response, framing)) => break (response, framing),
                        Err(error) => {
                            reject(client_writer, HttpResponse::service_unavailable()).await?;
                            return Err(error);
                        }
                    }
                }
            }
        }
    };

    let upload_incomplete = !upload_done;
    let status = response.status;
    let content_length_header = match &response_framing {
        Framing::Length(length) => Some(*length),
        _ => None,
    };
    let body_framing = if matches!(status, 204 | 304) {
        Framing::Length(0)
    } else {
        response_framing
    };
    let forward_chunked =
        matches!(body_framing, Framing::Chunked) && client_version == HttpVersion::Http11;
    let keep_alive = keep_alive_requested
        && !upload_incomplete
        && match &body_framing {
            Framing::Length(_) => true,
            Framing::Chunked => client_version == HttpVersion::Http11,
            Framing::Unspecified => false,
        };

    strip_hop_headers(&mut response.headers);
    if status != 204
        && let Some(length) = content_length_header
    {
        response.headers.set("Content-Length", length.to_string());
    }
    if matches!(body_framing, Framing::Chunked) && forward_chunked {
        response.headers.set("Transfer-Encoding", "chunked");
    }
    if keep_alive {
        response.headers.set("Connection", "keep-alive");
        response.headers.set("Proxy-Connection", "keep-alive");
        response.headers.set("Keep-Alive", "timeout=60");
    } else {
        response.headers.set("Connection", "close");
        response.headers.set("Proxy-Connection", "close");
        response.headers.remove("Keep-Alive");
    }
    write_response(client_writer, &response).await?;
    copy_response_body(
        &mut target_reader,
        client_writer,
        &body_framing,
        forward_chunked,
    )
    .await?;
    client_writer.flush().await?;
    Ok(keep_alive)
}

async fn upload_error(
    client_writer: &mut (impl AsyncWrite + Unpin),
    error: RelayError,
    response_started: bool,
) -> ProxyError {
    if !response_started {
        match &error {
            RelayError::TooLarge => {
                let _ = reject(client_writer, payload_too_large()).await;
                return ProxyError::InvalidMessage("HTTP request body too large");
            }
            RelayError::Read(_) => {
                let _ = reject(client_writer, HttpResponse::bad_request()).await;
                return error.into_proxy();
            }
            RelayError::Write(_) => return error.into_proxy(),
        }
    }
    error.into_proxy()
}

enum ResponseHead {
    Informational(HttpResponse),
    Final(HttpResponse, Framing),
}

async fn read_response_head(
    head_buffer: &mut HeadBuffer,
    target: &mut (impl AsyncBufRead + Unpin),
) -> Result<ResponseHead, ProxyError> {
    let head = head_buffer
        .read(target)
        .await?
        .ok_or(HttpError::Truncated)?;
    let (response, _) = decode_response(&head)?;
    let framing = read_framing(&response.headers)?;
    if response.status == 101 {
        return Err(ProxyError::Unsupported("HTTP upgrade"));
    }
    if (100..200).contains(&response.status) {
        Ok(ResponseHead::Informational(response))
    } else {
        Ok(ResponseHead::Final(response, framing))
    }
}

struct HeadBuffer {
    data: Vec<u8>,
    limit: usize,
}

impl HeadBuffer {
    fn new(limit: usize) -> Self {
        Self {
            data: Vec::new(),
            limit,
        }
    }

    /// Reads one complete HTTP head into `data`. Cancellation-safe: bytes
    /// already consumed into `data` remain available on the next call.
    async fn read(
        &mut self,
        reader: &mut (impl AsyncBufRead + Unpin),
    ) -> Result<Option<Vec<u8>>, ProxyError> {
        loop {
            if let Some(index) = self
                .data
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
            {
                let end = index.checked_add(4).ok_or(HttpError::HeadersTooLarge)?;
                let head = self.data.get(..end).ok_or(HttpError::Truncated)?.to_vec();
                self.data.clear();
                return Ok(Some(head));
            }
            let remaining = self.limit.saturating_sub(self.data.len());
            if remaining == 0 {
                self.data.clear();
                return Err(HttpError::HeadersTooLarge.into());
            }
            let read = {
                let mut limited = (&mut *reader).take(remaining as u64);
                limited.read_until(b'\n', &mut self.data).await?
            };
            if read == 0 {
                if self.data.is_empty() {
                    return Ok(None);
                }
                self.data.clear();
                return Err(HttpError::Truncated.into());
            }
        }
    }
}

fn strip_hop_headers(headers: &mut Headers) {
    let mut hop: HashSet<_> = headers
        .get_all("Connection")
        .into_iter()
        .flat_map(|value| value.split(','))
        .map(|name| name.trim().to_ascii_lowercase())
        .collect();
    hop.extend(
        [
            "connection",
            "keep-alive",
            "proxy-connection",
            "proxy-authorization",
            "proxy-authenticate",
            "te",
            "trailer",
            "trailers",
            "transfer-encoding",
            "upgrade",
            "content-length", // Regenerated from the framing selected for the next hop.
        ]
        .map(str::to_owned),
    );
    headers.retain(|header| !hop.contains(&header.name.to_ascii_lowercase()));
}

fn set_keep_alive_headers(response: &mut HttpResponse) {
    response.headers.set("Connection", "keep-alive");
    response.headers.set("Proxy-Connection", "keep-alive");
    response.headers.set("Keep-Alive", "timeout=60");
}

async fn reject(
    stream: &mut (impl AsyncWrite + Unpin),
    mut response: HttpResponse,
) -> Result<(), ProxyError> {
    response.headers.set("Connection", "close");
    response.headers.set("Proxy-Connection", "close");
    response.headers.set("Content-Length", "0");
    write_response(stream, &response).await?;
    stream.shutdown().await?;
    Ok(())
}

async fn write_response(
    stream: &mut (impl AsyncWrite + Unpin),
    response: &HttpResponse,
) -> Result<(), ProxyError> {
    let mut wire = Vec::new();
    encode_response(response, &mut wire)?;
    stream.write_all(&wire).await?;
    stream.flush().await?;
    Ok(())
}
