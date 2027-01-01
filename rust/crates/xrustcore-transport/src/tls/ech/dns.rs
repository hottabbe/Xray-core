//! DNS HTTPS (65), SvcParamKey ech (5). Bootstrap the resolver without
//! entering the TLS client cache or recursively resolving another ECH list.

mod dial;
pub(super) use dial::ResolverDialer;
#[cfg(test)]
mod tests;

use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, Mutex},
    time::Duration,
};

use bytes::Bytes;
use http::{Method, Request, StatusCode, Uri, header, uri::Authority};
use http_body_util::Full;
use tokio::time::timeout;
use xrustcore_dns::wire::{
    MAX_MESSAGE_SIZE, Message, Name, OptOption, RCode, Record, RecordClass, RecordData, RecordType,
};
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_session::CancellationToken;
use xrustcore_util::{
    http::{self as http_util, Url, h2, resolver},
    padding::h2_base62_pad,
    random_between,
};
use xrustcore_utls::{ClientHelloParams, ClientHelloSpec, build_client_hello};

use crate::{TransportError, http_common::headers, tls::config};

const INVALID: TransportError =
    TransportError::InvalidConfig("invalid ECH DNS response or endpoint");

type Connections = tokio::sync::Mutex<HashMap<Authority, h2::Sender>>;

fn connections(server: &str, dialer: &ResolverDialer) -> Arc<Connections> {
    static DEFAULT: LazyLock<Mutex<HashMap<String, Arc<Connections>>>> =
        LazyLock::new(Mutex::default);
    // The default System dial has no source or routed stream to tie it to
    // the calling lookup. Keep configured or proxied sockets query-scoped.
    if dialer.default_socket {
        let mut pools = DEFAULT.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pool) = pools.get(server) {
            return pool.clone();
        }
        if pools.len() < 64 {
            return pools.entry(server.to_owned()).or_default().clone();
        }
    }
    Arc::default()
}

pub(super) async fn lookup(
    domain: &str,
    server: &str,
    dialer: ResolverDialer,
) -> Result<(Vec<u8>, Duration), TransportError> {
    if !matches!(
        config::server_name(domain)?,
        rustls_pki_types::ServerName::DnsName(_)
    ) {
        return Err(INVALID);
    }
    let mut query = Message::query(domain, RecordType::HTTPS).map_err(|_| INVALID)?;
    let cancel = CancellationToken::new();
    let _stop = cancel.clone().drop_guard();
    let budget = Duration::from_secs(if server.starts_with("udp://") { 5 } else { 30 });
    timeout(budget, async {
        let response = if server.starts_with("udp://") {
            let uri: Uri = server.parse().map_err(|_| INVALID)?;
            let dest = destination(&uri, Network::Udp, 53)?;
            let mut id = [0; 2];
            getrandom::fill(&mut id).map_err(|_| INVALID)?;
            query.header.id = u16::from_be_bytes(id);
            let request = query.to_bytes().map_err(|_| INVALID)?;
            let mut bytes = vec![0; 4097];
            let n = dialer.udp(dest, &request, &mut bytes, &cancel).await?;
            if n > 4096 {
                return Err(INVALID);
            }
            bytes.truncate(n);
            bytes
        } else {
            let h2c = server.starts_with("h2c://");
            let initial = if let Some(endpoint) = server.strip_prefix("h2c://") {
                http_util::parse_url(&format!("https://{endpoint}"))?
            } else if server.starts_with("https://") {
                http_util::parse_url(server)?
            } else {
                return Err(INVALID);
            };
            query.additionals.push(Record {
                name: Name::new(".").map_err(|_| INVALID)?,
                class: RecordClass(4096),
                ttl: 0,
                data: RecordData::Opt(vec![OptOption {
                    code: 12,
                    data: vec![0; fastrand::usize(100..300)],
                }]),
            });
            let bytes = Bytes::from(query.to_bytes().map_err(|_| INVALID)?);
            let connections = connections(server, &dialer);
            follow_redirects(&dialer, &cancel, initial, h2c, bytes, &connections).await?
        };
        answer(&response, &query)
    })
    .await
    .map_err(|_| TransportError::TimedOut(budget))?
}

fn destination(
    uri: &Uri,
    network: Network,
    default_port: u16,
) -> Result<Destination, TransportError> {
    let host = uri.host().ok_or(INVALID)?;
    if host.is_empty()
        || uri.port_u16() == Some(0)
        || uri.authority().is_none_or(|a| {
            a.as_str().contains('@') || (a.as_str() != host && uri.port_u16().is_none())
        })
    {
        return Err(INVALID);
    }
    Ok(Destination::new(
        network,
        Address::parse_host(host)?,
        Port::new(uri.port_u16().unwrap_or(default_port)),
    )?)
}

async fn follow_redirects(
    dialer: &ResolverDialer,
    cancel: &CancellationToken,
    initial: Url,
    h2c: bool,
    query: Bytes,
    connections: &Connections,
) -> Result<Vec<u8>, TransportError> {
    let mut defaults = HashMap::from([("Accept".into(), "application/dns-message".into())]);
    headers::defaults(&mut defaults, headers::Profile::Fetch);
    let padding_len =
        usize::try_from(random_between(100, 1000).map_err(|_| INVALID)?).map_err(|_| INVALID)?;
    let padding = h2_base62_pad(padding_len).map_err(|_| INVALID)?;
    let mut req = Request::builder()
        .header(header::CONTENT_TYPE, "application/dns-message")
        .header("x-padding", padding);
    for (name, value) in defaults {
        req = req.header(name, value);
    }
    let original = req.body(()).map_err(|_| INVALID)?.into_parts().0.headers;
    let mut headers = original.clone();
    let mut url = initial.clone();
    let mut strip_sensitive = false;
    let mut method = Method::POST;
    let mut payload = query;
    for request_count in 1..=10 {
        if url.scheme() != "https" {
            // Go's shared HTTP/2 transport keeps AllowHTTP disabled even
            // for h2c (which uses https on the wire and skips the TLS dial).
            return Err(TransportError::InvalidConfig(
                "unsupported ECH DoH redirect scheme",
            ));
        }
        let mut target = http_util::without_credentials(&url);
        target.set_fragment(None);
        let uri: Uri = target.as_str().parse().map_err(|_| INVALID)?;
        let authority = uri.authority().ok_or(INVALID)?.clone();
        let sender = {
            let mut connections = connections.lock().await;
            match connections.get(&authority) {
                Some(sender) if !sender.is_closed() => sender.clone(),
                _ => {
                    connections.retain(|_, sender| !sender.is_closed());
                    let sender = connect(dialer, cancel, &uri, h2c).await?;
                    if connections.len() < 16 {
                        connections.insert(authority, sender.clone());
                    }
                    sender
                }
            }
        };
        let mut request = Request::builder()
            .uri(uri)
            .method(method.clone())
            .body(Full::new(payload.clone()))
            .map_err(|_| INVALID)?;
        *request.headers_mut() = headers.clone();
        if let Some(auth) = http_util::basic_auth(&url) {
            request
                .headers_mut()
                .entry(header::AUTHORIZATION)
                .or_insert(auth);
        }
        let gzip = resolver::request_gzip(&method, request.headers_mut());
        let response = sender.exchange(request).await?;
        let status = response.status();
        let Some(location) = resolver::redirect_location(&response) else {
            let body = resolver::read(response, gzip, MAX_MESSAGE_SIZE)
                .await
                .map_err(std::io::Error::from)?;
            if status != StatusCode::OK {
                return Err(TransportError::HttpStatus(status.as_u16()));
            }
            return Ok(body);
        };
        let next = http_util::resolve_location(&url, &location)?;
        resolver::drain_redirect(response.into_body()).await;
        if request_count == 10 {
            return Err(TransportError::InvalidConfig(
                "stopped after 10 ECH DoH redirects",
            ));
        }
        if matches!(status.as_u16(), 301..=303) {
            method = Method::GET;
            payload = Bytes::new();
        }
        headers = http_util::redirect_headers(
            &original,
            &initial,
            &url,
            &next,
            &mut strip_sensitive,
            method == Method::GET,
        )?;
        url = next;
    }
    unreachable!("redirect limit returns inside the loop")
}

async fn connect(
    dialer: &ResolverDialer,
    cancel: &CancellationToken,
    uri: &Uri,
    h2c: bool,
) -> Result<h2::Sender, TransportError> {
    let dest = destination(uri, Network::Tcp, 443)?;
    let tcp = dialer.tcp(dest, h2c, cancel).await?;
    let profile = h2::Config::chromium_doh();
    if h2c {
        return Ok(profile.handshake(tcp).await?);
    }
    let host = uri.host().ok_or(INVALID)?;
    let verifier = config::site_verifier().await?;
    let browser = xrustcore_tls::browser::Client::new(config::server_name(host)?, verifier);
    let spec = ClientHelloSpec::Chrome155;
    let params = ClientHelloParams::new(spec, host).map_err(|_| INVALID)?;
    let raw = build_client_hello(spec, &params).map_err(|_| INVALID)?;
    let (tls, _) = browser
        .connect(tcp, &raw, Some(params.keys), None)
        .await
        .map_err(super::handshake)?;
    if tls.negotiated().alpn.as_deref() != Some(b"h2") {
        return Err(INVALID);
    }
    Ok(profile.handshake(tls).await?)
}

fn answer(bytes: &[u8], query: &Message) -> Result<(Vec<u8>, Duration), TransportError> {
    let msg = Message::parse(bytes).map_err(|_| INVALID)?;
    if !msg.header.is_response()
        || msg.header.is_truncated()
        || msg.header.opcode() != 0
        || msg.header.id != query.header.id
        || msg.rcode() != RCode::NO_ERROR
        || msg.questions != query.questions
    {
        return Err(INVALID);
    }
    for rr in msg.answers {
        if rr.class == RecordClass::IN
            && rr.name == query.questions[0].name
            && let RecordData::Https(data) = rr.data
            && let Some(ech) = parameter(&data)
        {
            return Ok((ech.to_vec(), Duration::from_secs(u64::from(rr.ttl))));
        }
    }
    Err(INVALID)
}

fn parameter(data: &[u8]) -> Option<&[u8]> {
    let ([hi, lo], mut rest) = data.split_first_chunk::<2>()?;
    if [*hi, *lo] == [0, 0] {
        return None;
    } // AliasMode
    // RFC 9460 forbids name compression in TargetName.
    let start = rest.len();
    loop {
        let (&len, tail) = rest.split_first()?;
        if len > 63 {
            return None;
        }
        rest = tail.get(usize::from(len)..)?;
        if len == 0 {
            break;
        }
    }
    if start - rest.len() > 255 {
        return None;
    }
    let mut previous = None;
    let mut ech = None;
    while !rest.is_empty() {
        let (id, tail) = rest.split_first_chunk()?;
        let id = u16::from_be_bytes(*id);
        if previous.is_some_and(|p| p >= id) {
            return None;
        }
        previous = Some(id);
        let (len, tail) = tail.split_first_chunk()?;
        let (value, tail) = tail.split_at_checked(usize::from(u16::from_be_bytes(*len)))?;
        if id == 5 && !value.is_empty() {
            ech = Some(value);
        }
        rest = tail;
    }
    ech
}
