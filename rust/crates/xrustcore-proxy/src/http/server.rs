//! Asynchronous HTTP/1.x CONNECT and plain HTTP proxy server.
//!
//! Plain HTTP requests are forwarded over one upstream connection per request
//! with streaming request and response bodies. As in Go, only
//! `Proxy-Connection: keep-alive` requests opt into client connection reuse.
//! CONNECT creates a single bidirectional tunnel.

mod body;

use std::{collections::HashMap, sync::Arc, time::Duration};

use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
    copy_bidirectional, join, split,
};
use tokio::try_join;
use xrustcore_net::Destination;
use xrustcore_transport::PrefixedStream;

use super::{
    HTTP_DEFAULT_PORT, Header, Headers, HttpError, HttpResponse, HttpVersion, MAX_HEADER_BYTES,
    MAX_REQUEST_LINE_LEN, MAX_STATUS_LINE_LEN, RequestTarget, constant_time_eq, encode_request,
    parse_basic_authorization,
    request::{ProxyRequestHead, decode_proxy_request},
    response::{decode_proxy_response, encode_proxy_response},
};
use crate::{
    BoxStream, Connector, DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_RELAY_TIMEOUT, ProxyError, timed,
};
use body::{
    Framing, RelayError, copy_request_body, copy_response_body, read_framing, trailer_names,
};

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
/// multiple requests on the same connection according to `Proxy-Connection`
/// and upstream response framing. Drop the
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
        let Some(head) = timed(
            config.handshake_timeout,
            "HTTP request head",
            request_head.read(&mut reader),
        )
        .await?
        else {
            return Ok(());
        };
        let request = decode_proxy_request(&normalize_head(&head))?;

        let (action, username) = match prepare_request(request, config) {
            Ok(action) => action,
            Err(error) => {
                let response = match &error {
                    ProxyError::Authentication => HttpResponse::proxy_auth_required(),
                    ProxyError::Http(HttpError::UnsupportedScheme(_)) => {
                        HttpResponse::not_implemented()
                    }
                    ProxyError::Unsupported("transparent HTTP proxy request") => {
                        HttpResponse::bad_request()
                    }
                    // net/http's parser and ParseHost close without a reply.
                    _ => return Err(error),
                };
                timed(
                    config.handshake_timeout,
                    "HTTP reply",
                    reject(&mut writer, response),
                )
                .await?;
                return Ok(());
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
            RequestAction::Plain(mut plain) => {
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
                let target = timed(config.handshake_timeout, "dial", async {
                    let dest = plain.dest.clone();
                    let attrs = std::mem::take(&mut plain.attributes);
                    match &session {
                        Some(session) => session.connect_http_request(dest, attrs).await,
                        None => connector.connect_http_request(dest, attrs).await,
                    }
                })
                .await;
                let target = match target {
                    // Go's dispatcher hands back a link before the origin dial.
                    // A dial failure therefore takes the response-read 503 path.
                    Err(_) => {
                        timed(
                            config.handshake_timeout,
                            "HTTP reply",
                            write_response(&mut writer, &HttpResponse::service_unavailable()),
                        )
                        .await?;
                        if keep_alive_requested
                            && matches!(plain.framing, Framing::Unspecified | Framing::Length(0))
                        {
                            continue;
                        }
                        return Ok(());
                    }
                    Ok(target) => target,
                };
                let reusable = timed(
                    config.relay_timeout,
                    "relay",
                    forward_http(&mut reader, &mut writer, target, plain, config),
                )
                .await?;
                if reusable && keep_alive_requested {
                    continue;
                }
                writer.shutdown().await?;
                return Ok(());
            }
        }
    }
}

struct PlainRequest {
    dest: Destination,
    head: Vec<u8>,
    framing: Framing,
    declared_trailers: bool,
    keep_alive: bool,
    method: String,
    attributes: HashMap<String, String>,
}

enum RequestAction {
    Connect { dest: Destination },
    Plain(PlainRequest),
}

fn prepare_request(
    parsed: ProxyRequestHead,
    config: &HttpServerConfig,
) -> Result<(RequestAction, Option<String>), ProxyError> {
    let ProxyRequestHead {
        mut request,
        authority,
        scheme_without_authority,
    } = parsed;
    let (framing, _) = read_framing(&request.headers, request.version)?;
    let trailers = trailer_names(&request.headers, framing)?;

    let username = if !config.accounts.is_empty() {
        let credentials = request
            .proxy_authorization()
            .and_then(|value| parse_basic_authorization(value).ok());
        let Some(credentials) = credentials.filter(|auth| {
            config.accounts.get(&auth.username).is_some_and(|password| {
                constant_time_eq(auth.password.as_bytes(), password.as_bytes())
            })
        }) else {
            return Err(ProxyError::Authentication);
        };
        Some(credentials.username)
    } else {
        None
    };

    if let Some(scheme) = scheme_without_authority
        && !scheme.eq_ignore_ascii_case("http")
    {
        return Err(HttpError::UnsupportedScheme(scheme).into());
    }
    if !request.is_connect() && !config.allow_transparent && authority.is_empty() {
        return Err(ProxyError::Unsupported("transparent HTTP proxy request"));
    }
    let dest = request.destination(HTTP_DEFAULT_PORT)?;
    if request.is_connect() {
        return Ok((RequestAction::Connect { dest }, username));
    }
    let keep_alive = request.proxy_connection_keep_alive();
    let path = match request.target {
        RequestTarget::Absolute { path, .. } => path,
        RequestTarget::Origin(path) if config.allow_transparent => path,
        _ => {
            return Err(ProxyError::Unsupported("transparent HTTP proxy request"));
        }
    };

    let mut attributes = HashMap::new();
    let raw_path = path.split('?').next().unwrap_or_default();
    attributes.insert(
        ":path".into(),
        percent_encoding::percent_decode_str(raw_path)
            .decode_utf8_lossy()
            .into_owned(),
    );
    attributes.insert(":method".into(), request.method.to_ascii_uppercase());
    request.target = RequestTarget::Origin(path);
    request.version = HttpVersion::Http11;
    strip_hop_headers(&mut request.headers);
    for header in request.headers.entries() {
        if !header.name.eq_ignore_ascii_case("Host") {
            attributes
                .entry(header.name.to_ascii_lowercase())
                .or_insert_with(|| header.value.clone());
        }
    }
    attributes.entry("user-agent".into()).or_default();
    let mut headers = Headers::new();
    headers.set("Host", authority);
    if let Some(ua) = request
        .headers
        .get("User-Agent")
        .filter(|ua| !ua.is_empty())
    {
        headers.set("User-Agent", ua);
    }
    request.headers.remove("Host");
    request.headers.remove("User-Agent");
    let zero_length = sends_zero_length(&request.method);
    let wire_framing = if matches!(framing, Framing::Unspecified) {
        Framing::Length(0)
    } else {
        framing
    };
    add_framing_headers(&mut headers, wire_framing, &trailers, zero_length);
    request.headers.set("Connection", "close");
    append_sorted(&mut headers, &request.headers);
    request.headers = headers;
    let mut head = Vec::new();
    encode_request(&request, &mut head)?;
    Ok((
        RequestAction::Plain(PlainRequest {
            dest,
            head,
            framing,
            declared_trailers: !trailers.is_empty(),
            keep_alive,
            method: request.method,
            attributes,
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

fn payload_too_large() -> HttpResponse {
    let mut response = HttpResponse::new(HttpVersion::Http11, 413, "Content Too Large");
    response.headers.set("Connection", "close");
    response.headers.set("Proxy-Connection", "close");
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
    W: AsyncWrite + Unpin + Send,
    C: Connector + ?Sized,
{
    timed(
        config.handshake_timeout,
        "HTTP reply",
        write_response(&mut writer, &HttpResponse::connect_established()),
    )
    .await?;
    let mut prefix = Vec::new();
    let mut target = timed(
        config.handshake_timeout,
        "dial",
        connector.connect_tunnel(dest, &mut reader, &mut prefix, Box::pin(async { Ok(()) })),
    )
    .await?;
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
    target: BoxStream,
    request: PlainRequest,
    config: &HttpServerConfig,
) -> Result<bool, ProxyError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (target_read, mut target_write) = split(target);
    let mut target_reader = BufReader::new(target_read);
    let mut response_started = false;
    let upload = async {
        target_write.write_all(&request.head).await?;
        target_write.flush().await?;
        copy_request_body(
            client_reader,
            &mut target_write,
            &request.framing,
            request.declared_trailers,
            config.max_request_body_bytes,
        )
        .await
        .map_err(|error| match error {
            RelayError::TooLarge => ProxyError::InvalidMessage("HTTP request body too large"),
            _ => error.into_proxy(),
        })?;
        target_write.flush().await?;
        Ok(())
    };
    let download = async {
        let response =
            read_response_head(&mut target_reader, client_writer, &mut response_started).await;
        response_started = true;
        match response {
            Ok(response) => {
                forward_response(target_reader, client_writer, &request.method, response).await
            }
            Err(_) => {
                write_response(client_writer, &HttpResponse::service_unavailable()).await?;
                Ok(true)
            }
        }
    };
    // As with Go task.Run, a successful response does not cancel the request
    // writer. The client can finish its upload after receiving the response.
    match try_join!(upload, download) {
        Ok(((), reusable)) => Ok(reusable),
        Err(error) => {
            if !response_started
                && matches!(
                    error,
                    ProxyError::InvalidMessage("HTTP request body too large")
                )
            {
                reject(client_writer, payload_too_large()).await?;
            }
            Err(error)
        }
    }
}

struct ResponseHead {
    response: HttpResponse,
    framing: Framing,
    content_length: Option<u64>,
    trailers: String,
}

async fn forward_response(
    mut target_reader: impl AsyncBufRead + Unpin,
    client_writer: &mut (impl AsyncWrite + Unpin),
    method: &str,
    parsed: ResponseHead,
) -> Result<bool, ProxyError> {
    let ResponseHead {
        mut response,
        framing,
        content_length,
        trailers,
    } = parsed;
    let status_has_body =
        !(100..200).contains(&response.status) && !matches!(response.status, 204 | 304);
    let head = method == "HEAD";
    let body_allowed = !head && status_has_body;
    let content_length = if head {
        content_length
    } else if status_has_body {
        match framing {
            Framing::Length(length) => Some(length),
            _ => None,
        }
    } else {
        Some(0)
    };
    let reusable = content_length.is_some();
    let wire_framing = match framing {
        Framing::Chunked => Framing::Chunked,
        _ => content_length.map_or(Framing::Unspecified, Framing::Length),
    };

    // ReadResponse removes the complete Connection field if any value says
    // close (HTTP/1.1); the proxy's hop-header filter runs after that.
    if response.version == HttpVersion::Http11
        && header_has_token(&response.headers, "Connection", "close")
    {
        response.headers.remove("Connection");
    }
    strip_hop_headers(&mut response.headers);
    let mut headers = Headers::new();
    if reusable {
        set_keep_alive_headers(&mut response);
    } else {
        headers.set("Connection", "close");
    }
    let zero_length = sends_zero_length(method);
    add_framing_headers(&mut headers, wire_framing, &trailers, zero_length);
    append_sorted(&mut headers, &response.headers);
    if matches!(wire_framing, Framing::Length(0)) && !zero_length && status_has_body {
        headers.set("Content-Length", "0");
    }
    response.headers = headers;
    write_response(client_writer, &response).await?;
    if body_allowed {
        copy_response_body(
            &mut target_reader,
            client_writer,
            &framing,
            !trailers.is_empty(),
        )
        .await?;
    } else if !head && matches!(wire_framing, Framing::Chunked) {
        // net/http writes a last chunk for its empty NoBody reader here.
        client_writer.write_all(b"0\r\n\r\n").await?;
        client_writer.flush().await?;
    }
    Ok(reusable)
}

async fn read_response_head(
    target: &mut (impl AsyncBufRead + Unpin),
    client: &mut (impl AsyncWrite + Unpin),
    response_started: &mut bool,
) -> Result<ResponseHead, ProxyError> {
    let mut buffer = HeadBuffer::new(MAX_STATUS_LINE_LEN + 2 + MAX_HEADER_BYTES);
    let mut head = buffer.read(target).await?.ok_or(HttpError::Truncated)?;
    if head
        .get(..56.min(head.len()))
        .and_then(|prefix| prefix.split(|&byte| byte == b'\n').next())
        .is_some_and(|line| {
            line.splitn(2, |&byte| byte == b' ')
                .nth(1)
                .is_some_and(|status| status.starts_with(b"1"))
        })
    {
        // Go forwards only the first 1xx head verbatim. It then invokes
        // ReadResponse once, which does not implement switching protocols.
        if !head.ends_with(b"\r\n\r\n") || head.len() > 1024 + 2 {
            return Err(ProxyError::InvalidMessage(
                "invalid HTTP informational response head",
            ));
        }
        *response_started = true;
        let _ = client.write_all(&head).await;
        let _ = client.flush().await;
        head = buffer.read(target).await?.ok_or(HttpError::Truncated)?;
    }
    let response = decode_proxy_response(&normalize_head(&head))?;
    let (framing, content_length) = read_framing(&response.headers, response.version)?;
    let trailers = trailer_names(&response.headers, framing)?;
    Ok(ResponseHead {
        response,
        framing,
        content_length,
        trailers,
    })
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

    /// Reads one complete HTTP head, retaining the line endings for 1xx relay.
    async fn read(
        &mut self,
        reader: &mut (impl AsyncBufRead + Unpin),
    ) -> Result<Option<Vec<u8>>, ProxyError> {
        loop {
            let start = self.data.len();
            let remaining = self.limit - start;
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
            if start != 0 && matches!(&self.data[start..], b"\n" | b"\r\n") {
                return Ok(Some(std::mem::take(&mut self.data)));
            }
        }
    }
}

// ReadRequest and ReadResponse accept LF and unfold MIME continuation lines.
fn normalize_head(head: &[u8]) -> Vec<u8> {
    let mut wire = Vec::with_capacity(head.len());
    for (index, line) in head
        .strip_suffix(b"\n")
        .unwrap_or(head)
        .split(|&byte| byte == b'\n')
        .enumerate()
    {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if index > 1 && matches!(line.first(), Some(b' ' | b'\t')) {
            wire.truncate(wire.len() - 2);
            while matches!(wire.last(), Some(b' ' | b'\t')) {
                wire.pop();
            }
            wire.push(b' ');
            let start = line
                .iter()
                .position(|byte| !matches!(byte, b' ' | b'\t'))
                .unwrap_or(line.len());
            let content = &line[start..];
            wire.extend_from_slice(content);
        } else {
            wire.extend_from_slice(line);
        }
        wire.extend_from_slice(b"\r\n");
    }
    wire
}

fn strip_hop_headers(headers: &mut Headers) {
    let connection = headers.get("Connection").unwrap_or_default().to_owned();
    for name in [
        "Connection",
        "Proxy-Connection",
        "Proxy-Authorization",
        "Proxy-Authenticate",
        "Te",
        "Trailers",
        "Upgrade",
        // net/http's transfer writer emits these separately.
        "Content-Length",
        "Transfer-Encoding",
        "Trailer",
    ]
    .into_iter()
    .chain(connection.split(',').map(str::trim))
    {
        headers.remove(name);
    }
}

fn canonical_name(name: &str) -> String {
    let mut start = true;
    name.chars()
        .map(|character| {
            let normalized = if start {
                character.to_ascii_uppercase()
            } else {
                character.to_ascii_lowercase()
            };
            start = character == '-';
            normalized
        })
        .collect()
}

fn append_sorted(output: &mut Headers, headers: &Headers) {
    let mut sorted: Vec<_> = headers
        .entries()
        .iter()
        .map(|header| Header {
            name: canonical_name(&header.name),
            value: header.value.clone(),
        })
        .collect();
    sorted.sort_by(|first, second| first.name.cmp(&second.name));
    for header in sorted {
        output.append(header.name, header.value);
    }
}

fn sends_zero_length(method: &str) -> bool {
    matches!(method, "POST" | "PUT" | "PATCH")
}

fn add_framing_headers(headers: &mut Headers, framing: Framing, trailers: &str, zero_length: bool) {
    match framing {
        Framing::Length(length) if length > 0 || zero_length => {
            headers.set("Content-Length", length.to_string());
        }
        Framing::Chunked => {
            headers.set("Transfer-Encoding", "chunked");
            if !trailers.is_empty() {
                headers.set("Trailer", trailers);
            }
        }
        _ => {}
    }
}

fn set_keep_alive_headers(response: &mut HttpResponse) {
    response.headers.set("Connection", "keep-alive");
    response.headers.set("Proxy-Connection", "keep-alive");
    response.headers.set("Keep-Alive", "timeout=60");
}

async fn reject(
    stream: &mut (impl AsyncWrite + Unpin),
    response: HttpResponse,
) -> Result<(), ProxyError> {
    write_response(stream, &response).await?;
    stream.shutdown().await?;
    Ok(())
}

async fn write_response(
    stream: &mut (impl AsyncWrite + Unpin),
    response: &HttpResponse,
) -> Result<(), ProxyError> {
    let mut wire = Vec::new();
    encode_proxy_response(response, &mut wire)?;
    stream.write_all(&wire).await?;
    stream.flush().await?;
    Ok(())
}
