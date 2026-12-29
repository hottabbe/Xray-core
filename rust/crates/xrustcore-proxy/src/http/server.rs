//! Asynchronous HTTP/1.x CONNECT and single-request forwarding.

mod body;

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};

use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
    copy_bidirectional, split,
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
use body::{Framing, copy_exact, read_framing};

#[derive(Clone)]
pub struct HttpServerConfig {
    /// With an empty map, authentication is not required.
    pub accounts: HashMap<String, String>,
    /// Allow origin-form requests using the Host header as the destination.
    pub allow_transparent: bool,
    /// Budget for the client request head. Dial and initial proxy replies each
    /// get a separate budget of the same duration.
    pub handshake_timeout: Duration,
    /// Maximum total time for a connected tunnel or plain HTTP exchange.
    pub relay_timeout: Duration,
}

impl Default for HttpServerConfig {
    fn default() -> Self {
        Self {
            accounts: HashMap::new(),
            allow_transparent: false,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            relay_timeout: DEFAULT_RELAY_TIMEOUT,
        }
    }
}

/// Handles one client connection; closes it after one plain HTTP request.
/// Drop the future to cancel the session and close both streams.
pub async fn handle_http<S, C>(
    stream: S,
    connector: Arc<C>,
    config: &HttpServerConfig,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    C: Connector + ?Sized,
{
    // Keep the buffered client stream for both tunnel early data and request bodies.
    let mut client = BufReader::new(stream);
    let prepared = timed(config.handshake_timeout, "HTTP request head", async {
        let head = read_head(&mut client, MAX_REQUEST_LINE_LEN + 2 + MAX_HEADER_BYTES).await?;
        let (request, _) = decode_request(&head)?;
        prepare_request(request, config)
    })
    .await;
    let (dest, forward) = match prepared {
        Ok(prepared) => prepared,
        Err(error) => {
            let response = match &error {
                ProxyError::Authentication => HttpResponse::proxy_auth_required(),
                ProxyError::MethodNotAllowed => {
                    HttpResponse::method_not_allowed("CONNECT, GET, POST")
                }
                ProxyError::Unsupported(_) | ProxyError::Http(HttpError::UnsupportedScheme(_)) => {
                    HttpResponse::not_implemented()
                }
                ProxyError::Timeout(_) => {
                    HttpResponse::new(HttpVersion::Http11, 408, "Request Timeout")
                }
                _ => HttpResponse::bad_request(),
            };
            timed(
                config.handshake_timeout,
                "HTTP reply",
                reject(&mut client, response),
            )
            .await?;
            return Err(error);
        }
    };
    let early_reply = forward.is_none() && connector.inspects_payload();
    if early_reply {
        timed(
            config.handshake_timeout,
            "HTTP reply",
            write_response(&mut client, &HttpResponse::connect_established()),
        )
        .await?;
    }
    let mut prefix = Vec::new();
    let dial = timed(config.handshake_timeout, "dial", async {
        if forward.is_some() {
            connector.connect_http(dest).await
        } else {
            connector
                .connect_with_payload(dest, &mut client, &mut prefix)
                .await
        }
    })
    .await;
    let mut target = match dial {
        Ok(target) => target,
        Err(error) if early_reply => return Err(error),
        Err(error) => {
            let response = HttpResponse::new(HttpVersion::Http11, 502, "Bad Gateway");
            timed(
                config.handshake_timeout,
                "HTTP reply",
                reject(&mut client, response),
            )
            .await?;
            return Err(error);
        }
    };

    if let Some(forward) = forward {
        timed(
            config.relay_timeout,
            "relay",
            forward_http(client, target, forward),
        )
        .await
    } else {
        if !early_reply {
            timed(
                config.handshake_timeout,
                "HTTP reply",
                write_response(&mut client, &HttpResponse::connect_established()),
            )
            .await?;
        }
        let mut client = PrefixedStream::new(prefix, client);
        timed(config.relay_timeout, "relay", async {
            copy_bidirectional(&mut client, &mut target).await?;
            Ok(())
        })
        .await
    }
}

struct ForwardRequest {
    head: Vec<u8>,
    body_len: Option<u64>,
}

fn prepare_request(
    mut request: HttpRequest,
    config: &HttpServerConfig,
) -> Result<(Destination, Option<ForwardRequest>), ProxyError> {
    if !config.accounts.is_empty() {
        let authorization = request.headers.get_all("Proxy-Authorization");
        let accepted = matches!(authorization.as_slice(), [value]
        if parse_basic_authorization(value).is_ok_and(|auth| {
            config.accounts.get(&auth.username).is_some_and(|password| {
                constant_time_eq(auth.password.as_bytes(), password.as_bytes())
            })
        }));
        if !accepted {
            return Err(ProxyError::Authentication);
        }
    }

    let dest = request.destination(HTTP_DEFAULT_PORT)?;
    if dest.port.get() == 0 {
        return Err(ProxyError::InvalidMessage("zero HTTP destination port"));
    }
    let body_len = match read_framing(&request.headers)? {
        Framing::Unspecified => None,
        Framing::Length(length) => Some(length),
        Framing::Chunked => return Err(ProxyError::Unsupported("chunked request body")),
    };
    if request.is_connect() {
        if body_len.unwrap_or(0) != 0 {
            return Err(ProxyError::InvalidMessage("CONNECT request body"));
        }
        return Ok((dest, None));
    }
    if !matches!(request.method.as_str(), "GET" | "POST") {
        return Err(ProxyError::MethodNotAllowed);
    }
    if request.headers.contains("Expect") || request.headers.contains("Upgrade") {
        return Err(ProxyError::Unsupported("HTTP expectations or upgrade"));
    }

    let (path, authority) = match request.target {
        RequestTarget::Absolute {
            address,
            port,
            path,
            ..
        } => {
            let authority = super::request::format_authority(&address, port)?;
            (path, authority)
        }
        RequestTarget::Origin(path) if config.allow_transparent && path.starts_with('/') => {
            let host = request.headers.get("Host").ok_or(HttpError::MissingHost)?;
            (path, host.to_owned())
        }
        _ => return Err(HttpError::InvalidRequestTarget.into()),
    };
    request.target = RequestTarget::Origin(path);
    strip_hop_headers(&mut request.headers);
    request.headers.set("Host", authority);
    if let Some(length) = body_len {
        request.headers.set("Content-Length", length.to_string());
    }
    request.headers.set("Connection", "close");
    let mut head = Vec::new();
    encode_request(&request, &mut head)?;
    Ok((dest, Some(ForwardRequest { head, body_len })))
}

async fn forward_http(
    mut client: impl AsyncRead + AsyncWrite + Unpin,
    mut target: BoxStream,
    request: ForwardRequest,
) -> Result<(), ProxyError> {
    let send_head = async {
        target.write_all(&request.head).await?;
        target.flush().await
    };
    if let Err(error) = send_head.await {
        reject(&mut client, HttpResponse::service_unavailable()).await?;
        return Err(error.into());
    }
    let (mut client_read, mut client_write) = split(client);
    let (target_read, mut target_write) = split(target);
    let upload = async {
        copy_exact(
            &mut client_read,
            &mut target_write,
            request.body_len.unwrap_or(0),
        )
        .await?;
        target_write.flush().await?;
        Ok::<_, ProxyError>(())
    };
    let download = forward_response(BufReader::new(target_read), &mut client_write);
    tokio::pin!(download);
    // An early final response (such as 413) can finish while the client is
    // still uploading. Neither direction runs as a detached task.
    tokio::select! {
        result = &mut download => result,
        result = upload => {
            result?;
            download.await
        }
    }
}

async fn forward_response(
    mut target: impl AsyncBufRead + Unpin,
    client: &mut (impl AsyncWrite + Unpin),
) -> Result<(), ProxyError> {
    let (response, framing) = match read_final_response(&mut target, client).await {
        Ok(response) => response,
        Err(ResponseError::Upstream(error)) => {
            reject(client, HttpResponse::service_unavailable()).await?;
            return Err(error);
        }
        Err(ResponseError::Client(error)) => return Err(error),
    };
    write_response(client, &response).await?;
    match framing {
        Framing::Length(length) => copy_exact(&mut target, client, length).await?,
        Framing::Chunked => body::copy_chunked(&mut target, client).await?,
        Framing::Unspecified => {
            tokio::io::copy(&mut target, client).await?;
        }
    }
    client.shutdown().await?;
    Ok(())
}

enum ResponseError {
    Upstream(ProxyError),
    Client(ProxyError),
}

async fn read_final_response(
    target: &mut (impl AsyncBufRead + Unpin),
    client: &mut (impl AsyncWrite + Unpin),
) -> Result<(HttpResponse, Framing), ResponseError> {
    const MAX_INFORMATIONAL: usize = 8;
    for informational in 0..=MAX_INFORMATIONAL {
        let (mut response, framing) = read_response(target)
            .await
            .map_err(ResponseError::Upstream)?;
        strip_hop_headers(&mut response.headers);
        match response.status {
            101 => {
                return Err(ResponseError::Upstream(ProxyError::Unsupported(
                    "HTTP upgrade",
                )));
            }
            100..=199 if informational < MAX_INFORMATIONAL => {
                write_response(client, &response)
                    .await
                    .map_err(ResponseError::Client)?;
            }
            100..=199 => break,
            _ => {
                response.headers.set("Connection", "close");
                if response.status != 204
                    && let Framing::Length(length) = framing
                {
                    response.headers.set("Content-Length", length.to_string());
                }
                let body = if matches!(response.status, 204 | 304) {
                    Framing::Length(0)
                } else {
                    framing
                };
                return Ok((response, body));
            }
        }
    }
    Err(ResponseError::Upstream(ProxyError::InvalidMessage(
        "too many informational responses",
    )))
}

async fn read_response(
    target: &mut (impl AsyncBufRead + Unpin),
) -> Result<(HttpResponse, Framing), ProxyError> {
    let head = read_head(target, MAX_STATUS_LINE_LEN + 2 + MAX_HEADER_BYTES).await?;
    let (response, _) = decode_response(&head)?;
    let framing = read_framing(&response.headers)?;
    Ok((response, framing))
}

async fn read_head(
    reader: &mut (impl AsyncBufRead + Unpin),
    limit: usize,
) -> Result<Vec<u8>, ProxyError> {
    let mut reader = reader.take(limit as u64);
    let mut head = Vec::new();
    loop {
        let start = head.len();
        if reader.read_until(b'\n', &mut head).await? == 0 {
            return Err(if reader.limit() == 0 {
                HttpError::HeadersTooLarge
            } else {
                HttpError::Truncated
            }
            .into());
        }
        if head[start..] == *b"\r\n" {
            return Ok(head);
        }
        if !head.ends_with(b"\r\n") {
            return Err(HttpError::InvalidLineEnding.into());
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

async fn reject(
    stream: &mut (impl AsyncWrite + Unpin),
    mut response: HttpResponse,
) -> Result<(), ProxyError> {
    response.headers.set("Connection", "close");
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
