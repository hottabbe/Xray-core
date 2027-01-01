//! Minimal UPnP IGD (InternetGatewayDevice 1/2) discovery and SOAP client.

use std::{
    collections::{HashMap, HashSet},
    future::Future,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use roxmltree::Document;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::mpsc,
    time::timeout,
};
use xrustcore_session::CancellationToken;

use super::{Gateway, GatewayFuture, PortMapError, SSDP_ADDR};

pub(crate) const URN_IG1: &str = "urn:schemas-upnp-org:device:InternetGatewayDevice:1";
pub(crate) const URN_IG2: &str = "urn:schemas-upnp-org:device:InternetGatewayDevice:2";
const URN_WAN_IP_1: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";
const URN_WAN_IP_2: &str = "urn:schemas-upnp-org:service:WANIPConnection:2";
const URN_WAN_PPP_1: &str = "urn:schemas-upnp-org:service:WANPPPConnection:1";
const SEARCH_ALL: &str = "ssdp:all";

const MAX_HTTP_HEADER: usize = 16 * 1024;
const MAX_HTTP_BODY: usize = 256 * 1024;
const MAX_CHUNKED_OVERHEAD: usize = 64 * 1024;
const MAX_SSDP_DATAGRAM: usize = 4096;
const DESCRIPTION_TIMEOUT: Duration = Duration::from_secs(3);
const RANDOM_ATTEMPTS: usize = 3;
const MIN_RANDOM_PORT: u16 = 10000;
const MAX_RANDOM_PORT_EXCLUSIVE: u16 = 65535;

fn is_upnp_service(service_type: &str) -> bool {
    matches!(service_type, URN_WAN_IP_1 | URN_WAN_IP_2 | URN_WAN_PPP_1)
}

pub(crate) fn xml_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct HttpUrl {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) path: String,
}

impl HttpUrl {
    fn host_header(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == 80 {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

fn parse_http_url(text: &str) -> Result<HttpUrl, PortMapError> {
    let text = text.trim();
    let rest = text
        .strip_prefix("http://")
        .ok_or_else(|| PortMapError::new(format!("unsupported UPnP URL: {text}")))?;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let mut tail = &rest[authority_end..];
    if let Some(hash) = tail.find('#') {
        tail = &tail[..hash];
    }
    let path = if tail.is_empty() {
        "/".to_string()
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        tail.to_string()
    };
    if authority.is_empty() {
        return Err(PortMapError::new("empty UPnP URL host"));
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let end = stripped
            .find(']')
            .ok_or_else(|| PortMapError::new("invalid IPv6 UPnP URL"))?;
        let host = stripped[..end].to_string();
        let rest = &stripped[end + 1..];
        let port = if let Some(port) = rest.strip_prefix(':') {
            port.parse::<u16>()
                .ok()
                .filter(|&p| p != 0)
                .ok_or_else(|| PortMapError::new("invalid UPnP URL port"))?
        } else if rest.is_empty() {
            80
        } else {
            return Err(PortMapError::new("invalid UPnP URL authority"));
        };
        (host, port)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if host.contains(':') {
            return Err(PortMapError::new("invalid UPnP URL authority"));
        }
        let port = port
            .parse::<u16>()
            .ok()
            .filter(|&p| p != 0)
            .ok_or_else(|| PortMapError::new("invalid UPnP URL port"))?;
        (host.to_string(), port)
    } else {
        (authority.to_string(), 80)
    };
    if host.is_empty()
        || host
            .chars()
            .any(|c| c.is_whitespace() || c == '/' || c == '\\')
    {
        return Err(PortMapError::new("invalid UPnP URL host"));
    }
    Ok(HttpUrl { host, port, path })
}

fn resolve_url(base: &HttpUrl, reference: &str) -> Result<HttpUrl, PortMapError> {
    let reference = reference.trim();
    if reference.starts_with("http://") || reference.starts_with("https://") {
        return parse_http_url(reference);
    }
    if reference.starts_with('/') {
        return Ok(HttpUrl {
            host: base.host.clone(),
            port: base.port,
            path: reference.to_string(),
        });
    }
    let mut path = base.path.clone();
    if let Some(pos) = path.rfind('/') {
        path.truncate(pos + 1);
    } else {
        path.clear();
        path.push('/');
    }
    path.push_str(reference);
    Ok(HttpUrl {
        host: base.host.clone(),
        port: base.port,
        path,
    })
}

async fn resolve_host(host: &str, port: u16) -> Result<SocketAddr, PortMapError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let addresses = xrustcore_net::system_lookup(host, port)
        .await
        .map_err(|e| PortMapError::new(format!("UPnP host lookup failed: {e}")))?;
    addresses
        .into_iter()
        .next()
        .ok_or_else(|| PortMapError::new("UPnP host did not resolve"))
}

async fn run_bounded<F, T>(
    timeout_duration: Duration,
    cancel: CancellationToken,
    future: F,
) -> Result<T, PortMapError>
where
    F: Future<Output = Result<T, PortMapError>>,
{
    tokio::select! {
        _ = cancel.cancelled() => Err(PortMapError::new("cancelled")),
        result = timeout(timeout_duration, future) => {
            match result {
                Ok(value) => value,
                Err(_) => Err(PortMapError::new("timed out")),
            }
        }
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if needle.is_empty() || start >= haystack.len() {
        return None;
    }
    haystack[start..]
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|pos| pos + start)
}

enum Chunked {
    Incomplete,
    Complete(Vec<u8>),
}

fn decode_chunked(data: &[u8], max: usize) -> Result<Chunked, PortMapError> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    loop {
        let Some(line_end) = find_bytes(data, b"\r\n", pos) else {
            return Ok(Chunked::Incomplete);
        };
        let line = &data[pos..line_end];
        let size_part = line.split(|&b| b == b';').next().unwrap_or(line);
        let size_text = std::str::from_utf8(size_part)
            .map_err(|_| PortMapError::new("malformed chunked HTTP response"))?
            .trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| PortMapError::new("malformed chunked HTTP response"))?;
        pos = line_end + 2;
        if size == 0 {
            if data.len() < pos + 2 {
                return Ok(Chunked::Incomplete);
            }
            if &data[pos..pos + 2] == b"\r\n" {
                return Ok(Chunked::Complete(out));
            }
            if find_bytes(data, b"\r\n\r\n", pos).is_some() {
                return Ok(Chunked::Complete(out));
            }
            return Ok(Chunked::Incomplete);
        }
        if out.len().saturating_add(size) > max {
            return Err(PortMapError::new("oversized HTTP body"));
        }
        if data.len() < pos.saturating_add(size).saturating_add(2) {
            return Ok(Chunked::Incomplete);
        }
        out.extend_from_slice(&data[pos..pos + size]);
        pos += size;
        if &data[pos..pos + 2] != b"\r\n" {
            return Err(PortMapError::new("malformed chunked HTTP response"));
        }
        pos += 2;
    }
}

struct HttpResponse {
    status: u16,
    body: Vec<u8>,
}

async fn read_http_response(stream: &mut TcpStream) -> Result<HttpResponse, PortMapError> {
    let mut raw = Vec::with_capacity(2048);
    let mut temp = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut status = 0u16;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    loop {
        let read = stream
            .read(&mut temp)
            .await
            .map_err(|e| PortMapError::new(format!("HTTP read failed: {e}")))?;
        if read == 0 {
            break;
        }
        if raw.len().saturating_add(read) > MAX_HTTP_HEADER + MAX_HTTP_BODY + MAX_CHUNKED_OVERHEAD {
            return Err(PortMapError::new("oversized HTTP response"));
        }
        raw.extend_from_slice(&temp[..read]);
        if header_end.is_none() {
            if let Some(pos) = find_bytes(&raw, b"\r\n\r\n", 0) {
                if pos > MAX_HTTP_HEADER {
                    return Err(PortMapError::new("oversized HTTP headers"));
                }
                let head = std::str::from_utf8(&raw[..pos])
                    .map_err(|_| PortMapError::new("invalid HTTP response headers"))?;
                let mut lines = head.split("\r\n");
                let status_line = lines
                    .next()
                    .ok_or_else(|| PortMapError::new("empty HTTP response"))?;
                let mut parts = status_line.split_whitespace();
                let version = parts.next().unwrap_or("");
                let code = parts.next().unwrap_or("");
                if !version.starts_with("HTTP/1.") {
                    return Err(PortMapError::new("invalid HTTP status line"));
                }
                status = code
                    .parse::<u16>()
                    .map_err(|_| PortMapError::new("invalid HTTP status code"))?;
                for line in lines {
                    let Some((name, value)) = line.split_once(':') else {
                        continue;
                    };
                    match name.trim().to_ascii_lowercase().as_str() {
                        "content-length" => {
                            let length = value
                                .trim()
                                .parse::<usize>()
                                .map_err(|_| PortMapError::new("invalid HTTP Content-Length"))?;
                            if length > MAX_HTTP_BODY {
                                return Err(PortMapError::new("oversized HTTP body"));
                            }
                            content_length = Some(length);
                        }
                        "transfer-encoding"
                            if value
                                .split(',')
                                .any(|part| part.trim().eq_ignore_ascii_case("chunked")) =>
                        {
                            chunked = true;
                        }
                        _ => {}
                    }
                }
                header_end = Some(pos + 4);
            } else if raw.len() > MAX_HTTP_HEADER {
                return Err(PortMapError::new("oversized HTTP headers"));
            } else {
                continue;
            }
        }
        let Some(end) = header_end else {
            continue;
        };
        let body = &raw[end..];
        if chunked {
            if body.len() > MAX_HTTP_BODY + MAX_CHUNKED_OVERHEAD {
                return Err(PortMapError::new("oversized HTTP body"));
            }
            match decode_chunked(body, MAX_HTTP_BODY)? {
                Chunked::Complete(decoded) => {
                    return Ok(HttpResponse {
                        status,
                        body: decoded,
                    });
                }
                Chunked::Incomplete => continue,
            }
        }
        if let Some(length) = content_length {
            if body.len() >= length {
                return Ok(HttpResponse {
                    status,
                    body: body[..length].to_vec(),
                });
            }
        } else if body.len() > MAX_HTTP_BODY {
            return Err(PortMapError::new("oversized HTTP body"));
        }
    }
    let Some(end) = header_end else {
        return Err(PortMapError::new("malformed HTTP response"));
    };
    let body = &raw[end..];
    if chunked {
        return match decode_chunked(body, MAX_HTTP_BODY)? {
            Chunked::Complete(decoded) => Ok(HttpResponse {
                status,
                body: decoded,
            }),
            Chunked::Incomplete => Err(PortMapError::new("truncated chunked HTTP body")),
        };
    }
    if let Some(length) = content_length {
        if body.len() < length {
            return Err(PortMapError::new("truncated HTTP body"));
        }
        return Ok(HttpResponse {
            status,
            body: body[..length].to_vec(),
        });
    }
    if body.len() > MAX_HTTP_BODY {
        return Err(PortMapError::new("oversized HTTP body"));
    }
    Ok(HttpResponse {
        status,
        body: body.to_vec(),
    })
}

async fn http_request(
    url: &HttpUrl,
    method: &str,
    headers: &[(&str, String)],
    body: &[u8],
) -> Result<HttpResponse, PortMapError> {
    let address = resolve_host(&url.host, url.port).await?;
    let mut stream = TcpStream::connect(address)
        .await
        .map_err(|e| PortMapError::new(format!("HTTP connect failed: {e}")))?;
    let mut request = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
        url.path,
        url.host_header()
    );
    for (name, value) in headers {
        request.push_str(name);
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| PortMapError::new(format!("HTTP write failed: {e}")))?;
    if !body.is_empty() {
        stream
            .write_all(body)
            .await
            .map_err(|e| PortMapError::new(format!("HTTP write failed: {e}")))?;
    }
    read_http_response(&mut stream).await
}

#[derive(Clone, Debug)]
pub(super) struct UpnpService {
    pub(super) service_type: String,
    pub(super) control_url: HttpUrl,
}

#[derive(Clone, Debug)]
pub(super) struct ParsedDescription {
    pub(super) url_base: HttpUrl,
    pub(super) services: Vec<UpnpService>,
}

fn child_text(node: roxmltree::Node<'_, '_>, name: &str) -> Option<String> {
    node.children()
        .find(|child| child.is_element() && child.tag_name().name() == name)
        .and_then(|child| child.text())
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty())
}

pub(super) fn parse_description(
    xml: &str,
    location: &str,
) -> Result<ParsedDescription, PortMapError> {
    let document = Document::parse(xml)
        .map_err(|e| PortMapError::new(format!("invalid UPnP description XML: {e}")))?;
    let location_url = parse_http_url(location)?;
    let url_base = document
        .descendants()
        .find(|node| node.is_element() && node.tag_name().name() == "URLBase")
        .and_then(|node| node.text())
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(parse_http_url)
        .transpose()?
        .unwrap_or_else(|| location_url.clone());
    let mut services = Vec::new();
    for node in document
        .descendants()
        .filter(|node| node.is_element() && node.tag_name().name() == "service")
    {
        let Some(service_type) = child_text(node, "serviceType") else {
            continue;
        };
        if !is_upnp_service(&service_type) {
            continue;
        }
        let Some(control_url) = child_text(node, "controlURL") else {
            continue;
        };
        let control_url = resolve_url(&url_base, &control_url)?;
        services.push(UpnpService {
            service_type,
            control_url,
        });
    }
    Ok(ParsedDescription { url_base, services })
}

fn parse_ssdp_location(datagram: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(datagram).ok()?;
    let mut lines = text.split("\r\n");
    let status = lines.next()?;
    let mut parts = status.split_whitespace();
    if !parts.next()?.starts_with("HTTP/1.") || parts.next()? != "200" {
        return None;
    }
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("location")
        {
            let value = value.trim();
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

fn ssdp_search_request(target: &str) -> String {
    format!(
        "M-SEARCH * HTTP/1.1\r\nHOST: {SSDP_ADDR}\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: {target}\r\n\r\n"
    )
}

pub(crate) async fn discover(
    targets: Vec<SocketAddr>,
    ssdp_wait: Duration,
    overall_timeout: Duration,
    sender: mpsc::UnboundedSender<Arc<dyn Gateway>>,
) {
    let Ok(socket) = UdpSocket::bind("0.0.0.0:0").await else {
        return;
    };
    let mut sent_any = false;
    for target in targets {
        for search in [URN_IG1, URN_IG2, SEARCH_ALL] {
            if socket
                .send_to(ssdp_search_request(search).as_bytes(), target)
                .await
                .is_ok()
            {
                sent_any = true;
            }
        }
    }
    if !sent_any {
        return;
    }
    let deadline = tokio::time::Instant::now() + ssdp_wait;
    let mut locations = Vec::new();
    let mut seen = HashSet::new();
    let mut buffer = [0u8; MAX_SSDP_DATAGRAM];
    loop {
        let received = tokio::time::timeout_at(deadline, socket.recv_from(&mut buffer)).await;
        let Ok(Ok((length, _source))) = received else {
            break;
        };
        let Some(location) = parse_ssdp_location(&buffer[..length]) else {
            continue;
        };
        if seen.insert(location.clone()) {
            locations.push(location);
        }
    }
    let description_timeout = overall_timeout.min(DESCRIPTION_TIMEOUT);
    for location in locations {
        let fetched = timeout(description_timeout, async {
            let url = parse_http_url(&location)?;
            let response = http_request(&url, "GET", &[], &[]).await?;
            if response.status != 200 {
                return Err(PortMapError::new(format!(
                    "UPnP description HTTP status {}",
                    response.status
                )));
            }
            let text = std::str::from_utf8(&response.body)
                .map_err(|_| PortMapError::new("UPnP description is not UTF-8"))?;
            let parsed = parse_description(text, &location)?;
            let address = resolve_host(&parsed.url_base.host, parsed.url_base.port).await?;
            Ok::<_, PortMapError>((parsed, address.ip()))
        })
        .await;
        let Ok(Ok((parsed, device_ip))) = fetched else {
            continue;
        };
        for service in parsed.services {
            let gateway = UpnpGateway {
                service_type: service.service_type,
                control_url: service.control_url,
                device: device_ip,
                ports: Mutex::new(HashMap::new()),
            };
            if gateway.nat_enabled(description_timeout).await
                && sender.send(Arc::new(gateway)).is_err()
            {
                return;
            }
        }
    }
}

pub(crate) struct UpnpGateway {
    service_type: String,
    control_url: HttpUrl,
    device: IpAddr,
    ports: Mutex<HashMap<u16, u16>>,
}

impl UpnpGateway {
    async fn nat_enabled(&self, timeout: Duration) -> bool {
        let Ok(response) = self
            .soap_call("GetNATRSIPStatus", &[], timeout, CancellationToken::new())
            .await
        else {
            return false;
        };
        let Ok(document) = Document::parse(&response) else {
            return false;
        };
        let Some(status) = document
            .root_element()
            .children()
            .find(|node| node.has_tag_name("Body"))
            .and_then(|body| body.children().find(roxmltree::Node::is_element))
        else {
            return false;
        };
        let value = |name| {
            status
                .children()
                .find(|node| node.has_tag_name(name))
                .and_then(|node| node.text())
        };
        // go-nat checks NATEnabled only after goupnp decodes both SOAP booleans.
        matches!(
            value("NewRSIPAvailable"),
            Some("0" | "1" | "false" | "true" | "no" | "yes")
        ) && matches!(value("NewNATEnabled"), Some("1" | "true" | "yes"))
    }

    async fn local_ip(&self) -> Result<IpAddr, PortMapError> {
        let bind = if self.device.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(bind)
            .await
            .map_err(|e| PortMapError::new(format!("local address lookup failed: {e}")))?;
        socket
            .connect(SocketAddr::new(self.device, 9))
            .await
            .map_err(|e| PortMapError::new(format!("local address lookup failed: {e}")))?;
        Ok(socket
            .local_addr()
            .map_err(|e| PortMapError::new(format!("local address lookup failed: {e}")))?
            .ip())
    }

    async fn soap_call(
        &self,
        action: &str,
        arguments: &[(&str, String)],
        timeout: Duration,
        cancel: CancellationToken,
    ) -> Result<String, PortMapError> {
        let namespace = &self.service_type;
        let mut body = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:{action} xmlns:u=\"{}\">",
            xml_escape(namespace)
        );
        for (name, value) in arguments {
            body.push('<');
            body.push_str(name);
            body.push('>');
            body.push_str(&xml_escape(value));
            body.push_str("</");
            body.push_str(name);
            body.push('>');
        }
        body.push_str(&format!("</u:{action}></s:Body></s:Envelope>"));
        let headers = vec![
            ("SOAPACTION", format!("\"{namespace}#{action}\"")),
            ("CONTENT-TYPE", "text/xml; charset=\"utf-8\"".to_string()),
            ("Content-Length", body.len().to_string()),
        ];
        run_bounded(timeout, cancel, async {
            let response =
                http_request(&self.control_url, "POST", &headers, body.as_bytes()).await?;
            let text = if response.body.is_empty() {
                String::new()
            } else {
                String::from_utf8(response.body)
                    .map_err(|_| PortMapError::new("SOAP response is not UTF-8"))?
            };
            let fault = parse_soap_fault(&text);
            if let Some(fault) = fault {
                return Err(PortMapError::new(format!("SOAP fault: {fault}")));
            }
            if response.status != 200 {
                return Err(PortMapError::new(format!(
                    "SOAP request got HTTP {}",
                    response.status
                )));
            }
            if !text.trim().is_empty() {
                Document::parse(&text)
                    .map_err(|e| PortMapError::new(format!("invalid SOAP response XML: {e}")))?;
            }
            Ok(text)
        })
        .await
    }
}

fn parse_soap_fault(text: &str) -> Option<String> {
    let document = Document::parse(text).ok()?;
    let fault = document
        .descendants()
        .find(|node| node.is_element() && node.tag_name().name() == "Fault")?;
    let mut code = None;
    let mut explanation = None;
    for node in fault.descendants().filter(|node| node.is_element()) {
        match node.tag_name().name() {
            "faultcode" | "errorCode" if code.is_none() => {
                code = node.text().map(|s| s.trim().to_string());
            }
            "faultstring" | "errorDescription" if explanation.is_none() => {
                explanation = node.text().map(|s| s.trim().to_string());
            }
            _ => {}
        }
    }
    Some(format!(
        "Code: {} | Explanation: {}",
        code.unwrap_or_default(),
        explanation.unwrap_or_default()
    ))
}

impl Gateway for UpnpGateway {
    fn kind(&self) -> &'static str {
        "UPnP"
    }

    fn device_address(&self) -> IpAddr {
        self.device
    }

    fn get_external_address<'a>(
        &'a self,
        timeout: Duration,
        cancel: CancellationToken,
    ) -> GatewayFuture<'a, IpAddr> {
        Box::pin(async move {
            let text = self
                .soap_call("GetExternalIPAddress", &[], timeout, cancel)
                .await?;
            let document = Document::parse(&text)
                .map_err(|e| PortMapError::new(format!("invalid SOAP response XML: {e}")))?;
            let value = document
                .descendants()
                .find(|node| node.is_element() && node.tag_name().name() == "NewExternalIPAddress")
                .and_then(|node| node.text())
                .map(str::trim)
                .filter(|text| !text.is_empty())
                .ok_or_else(|| PortMapError::new("no external address"))?;
            value
                .parse::<IpAddr>()
                .map_err(|_| PortMapError::new("no external address"))
        })
    }

    fn add_port_mapping<'a>(
        &'a self,
        timeout: Duration,
        protocol: &'a str,
        internal_port: u16,
        description: &'a str,
        lifetime: Duration,
        cancel: CancellationToken,
    ) -> GatewayFuture<'a, u16> {
        Box::pin(async move {
            let protocol = match protocol {
                "udp" => "UDP",
                "tcp" => "TCP",
                other => return Err(PortMapError::new(format!("unknown protocol {other}"))),
            };
            run_bounded(timeout, cancel.clone(), async {
                let internal_ip = self.local_ip().await?;
                let lease = lifetime.as_secs().min(u32::MAX as u64) as u32;
                let existing = self
                    .ports
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&internal_port)
                    .copied();
                let mut last_error = None;
                let mut candidates = Vec::with_capacity(1 + RANDOM_ATTEMPTS);
                if let Some(port) = existing {
                    candidates.push(port);
                }
                for _ in 0..RANDOM_ATTEMPTS {
                    candidates.push(fastrand::u16(MIN_RANDOM_PORT..MAX_RANDOM_PORT_EXCLUSIVE));
                }
                for external_port in candidates {
                    let arguments = vec![
                        ("NewRemoteHost", String::new()),
                        ("NewExternalPort", external_port.to_string()),
                        ("NewProtocol", protocol.to_string()),
                        ("NewInternalPort", internal_port.to_string()),
                        ("NewInternalClient", internal_ip.to_string()),
                        ("NewEnabled", "1".to_string()),
                        ("NewPortMappingDescription", description.to_string()),
                        ("NewLeaseDuration", lease.to_string()),
                    ];
                    match self
                        .soap_call("AddPortMapping", &arguments, timeout, cancel.clone())
                        .await
                    {
                        Ok(_) => {
                            self.ports
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .insert(internal_port, external_port);
                            return Ok(external_port);
                        }
                        Err(error) => last_error = Some(error),
                    }
                }
                Err(last_error.unwrap_or_else(|| PortMapError::new("add port mapping failed")))
            })
            .await
        })
    }

    fn delete_port_mapping<'a>(
        &'a self,
        timeout: Duration,
        protocol: &'a str,
        internal_port: u16,
        cancel: CancellationToken,
    ) -> GatewayFuture<'a, ()> {
        Box::pin(async move {
            let protocol = match protocol {
                "udp" => "UDP",
                "tcp" => "TCP",
                other => return Err(PortMapError::new(format!("unknown protocol {other}"))),
            };
            let external_port = self
                .ports
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&internal_port);
            let Some(external_port) = external_port else {
                return Ok(());
            };
            let arguments = vec![
                ("NewRemoteHost", String::new()),
                ("NewExternalPort", external_port.to_string()),
                ("NewProtocol", protocol.to_string()),
            ];
            self.soap_call("DeletePortMapping", &arguments, timeout, cancel)
                .await
                .map(|_| ())
        })
    }
}
