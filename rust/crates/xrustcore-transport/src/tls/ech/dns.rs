//! DNS HTTPS (65), SvcParamKey ech (5). Bootstrap the resolver without
//! entering the TLS client cache or recursively resolving another ECH list.

use std::{collections::HashMap, time::Duration};

use bytes::Bytes;
use http::{Request, Uri};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::timeout,
};
use xrustcore_dns::wire::{
    Message, Name, OptOption, RCode, Record, RecordClass, RecordData, RecordType,
};
use xrustcore_net::{Address, Destination, DialOptions, Network, Port, TcpKeepAliveConfig};
use xrustcore_util::{padding::h2_base62_pad, random_between};
use xrustcore_utls::{ClientHelloParams, ClientHelloSpec, build_client_hello};

use crate::{BoxStream, DialerProxy, TransportError, http_common::headers, tls::config};

const INVALID: TransportError =
    TransportError::InvalidConfig("invalid ECH DNS response or endpoint");

pub(super) async fn lookup(
    domain: &str,
    server: &str,
    keepalive: TcpKeepAliveConfig,
    proxy: Option<(&dyn DialerProxy, String)>,
    cancel: &xrustcore_session::CancellationToken,
) -> Result<(Vec<u8>, Duration), TransportError> {
    let uri: Uri = server.parse().map_err(|_| INVALID)?;
    let host = uri.host().ok_or(INVALID)?;
    if host.is_empty()
        || uri.port_u16() == Some(0)
        || uri.authority().is_none_or(|a| {
            a.as_str().contains('@') || (a.as_str() != host && uri.port_u16().is_none())
        })
        || !matches!(
            config::server_name(domain)?,
            rustls_pki_types::ServerName::DnsName(_)
        )
    {
        return Err(INVALID);
    }
    let mut query = Message::query(domain, RecordType::HTTPS).map_err(|_| INVALID)?;
    let (network, port, budget) = match uri.scheme_str() {
        Some("udp") if uri.path() == "/" && uri.query().is_none() => {
            (Network::Udp, 53, Duration::from_secs(5))
        }
        Some("https" | "h2c") => (Network::Tcp, 443, Duration::from_secs(30)),
        _ => return Err(INVALID),
    };
    let dest = Destination::new(
        network,
        Address::parse_host(host)?,
        Port::new(uri.port_u16().unwrap_or(port)),
    )?;
    let options = DialOptions {
        connect_timeout: budget,
        ..Default::default()
    };
    let response = timeout(budget, async {
        if network == Network::Udp {
            let mut id = [0; 2];
            getrandom::fill(&mut id).map_err(|_| INVALID)?;
            query.header.id = u16::from_be_bytes(id);
            let request = query.to_bytes().map_err(|_| INVALID)?;
            let mut bytes = vec![0; 4097];
            let n = if let Some((hook, tag)) = proxy {
                let link = hook.dial_proxy_udp(&tag, dest, cancel.clone()).await?;
                link.send(&request).await?;
                link.recv(&mut bytes).await?
            } else {
                let socket = options.dial_udp(&dest).await?;
                socket.send(&request).await?;
                socket.recv(&mut bytes).await?
            };
            if n > 4096 {
                return Err(INVALID);
            }
            bytes.truncate(n);
            return Ok(bytes);
        }
        query.additionals.push(Record {
            name: Name::new(".").map_err(|_| INVALID)?,
            class: RecordClass(4096),
            ttl: 0,
            data: RecordData::Opt(vec![OptOption {
                code: 12,
                data: vec![0; fastrand::usize(100..300)],
            }]),
        });
        let query = Bytes::from(query.to_bytes().map_err(|_| INVALID)?);
        let tcp: BoxStream = match proxy {
            Some((hook, tag)) if uri.scheme_str() == Some("h2c") => {
                hook.dial_proxy_h2c(&tag, dest, cancel.clone()).await?
            }
            Some((hook, tag)) => hook.dial_proxy(&tag, dest, cancel.clone()).await?,
            None => Box::new(options.dial_tcp_with_keepalive(&dest, keepalive).await?),
        };
        if uri.scheme_str() == Some("h2c") {
            return doh(tcp, &uri, query).await;
        }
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
        doh(tls, &uri, query).await
    })
    .await
    .map_err(|_| TransportError::TimedOut(budget))??;
    answer(&response, &query)
}

async fn doh(
    io: impl AsyncRead + AsyncWrite + Unpin,
    uri: &Uri,
    query: Bytes,
) -> Result<Vec<u8>, TransportError> {
    let (sender, connection) = h2::client::Builder::new()
        .max_header_list_size(32 * 1024)
        .enable_push(false)
        .handshake(io)
        .await?;
    let request = async {
        let url = Uri::builder()
            .scheme("https")
            .authority(uri.authority().ok_or(INVALID)?.clone())
            .path_and_query(uri.path_and_query().ok_or(INVALID)?.clone())
            .build()
            .map_err(|_| INVALID)?;
        let mut defaults = HashMap::from([("Accept".into(), "application/dns-message".into())]);
        headers::defaults(&mut defaults, headers::Profile::Fetch);
        let padding_len = usize::try_from(random_between(100, 1000).map_err(|_| INVALID)?)
            .map_err(|_| INVALID)?;
        let padding = h2_base62_pad(padding_len).map_err(|_| INVALID)?;
        let mut req = Request::post(url)
            .version(http::Version::HTTP_2)
            .header("content-type", "application/dns-message")
            .header("x-padding", padding);
        for (k, v) in defaults {
            req = req.header(k, v);
        }
        let mut sender = sender.ready().await?;
        let (response, mut body) =
            sender.send_request(req.body(()).map_err(|_| INVALID)?, false)?;
        body.send_data(query, true)?;
        let response = response.await?;
        if response.status() != 200 {
            return Err(TransportError::HttpStatus(response.status().as_u16()));
        }
        let mut body = response.into_body();
        let mut bytes = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk?;
            if bytes.len() + chunk.len() > u16::MAX as usize {
                return Err(INVALID);
            }
            bytes.extend_from_slice(&chunk);
            body.flow_control().release_capacity(chunk.len())?;
        }
        Ok(bytes)
    };
    tokio::select! {
        result = request => result,
        result = connection => { result?; Err(INVALID) },
    }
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
