use std::{
    future::ready,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use futures_util::{Stream, StreamExt, stream};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf},
    sync::{Mutex, mpsc},
    task::JoinHandle,
    time::timeout,
};
use xrustcore_apps::log::Level;
use xrustcore_core::async_trait;
use xrustcore_dns::{
    DnsError, fakedns,
    wire::{Header, Message, RCode, Record, RecordClass, RecordData, RecordType},
};
use xrustcore_geodata::GeoSiteMatcher;
use xrustcore_net::{Address, Destination, Network, Port};
use xrustcore_proto::xray::{
    common::net::Network as ProtoNetwork,
    proxy::dns::{Config, DnsRuleConfig, RuleAction},
    transport::internet::DomainStrategy,
};
use xrustcore_proxy::{AsyncStream, BoxStream, ProxyError, udp::UdpSession};
use xrustcore_transport::{MemoryStreamConfig, StreamAddr};

use crate::{
    SettingsResult, config::parse_address, dispatch::RoutedConnector, dns, geo::GeoAssets,
    stats::Traffic,
};

// Go's DNS TCP reader and packet buffers use buf.Size.
const FRAME_LIMIT: usize = 8192;
const UDP_QUEUE: usize = 8;
const IN_FLIGHT: usize = 8;

struct Rule {
    action: RuleAction,
    qtypes: Vec<u16>,
    domains: Vec<(Arc<GeoSiteMatcher>, bool)>,
    rcode: RCode,
}

impl Rule {
    fn new(rule: DnsRuleConfig, geo: &mut GeoAssets<'_>) -> SettingsResult<Self> {
        let action = RuleAction::try_from(rule.action)?;
        // A synthesized response has no EDNS extended RCODE field.
        if rule.r_code > 15 {
            return Err("DNS rule rCode exceeds the 4-bit header field".into());
        }
        let mut qtypes = rule
            .q_type
            .into_iter()
            .map(u16::try_from)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| "DNS rule qType out of range")?;
        qtypes.sort_unstable();
        qtypes.dedup();
        Ok(Self {
            action,
            qtypes,
            domains: rule
                .domain
                .into_iter()
                .map(|rule| dns::domain(rule, geo))
                .collect::<SettingsResult<_>>()?,
            rcode: RCode(rule.r_code as u16),
        })
    }

    fn matches(&self, qtype: RecordType, name: &str) -> bool {
        (self.qtypes.is_empty() || self.qtypes.binary_search(&qtype.0).is_ok())
            && (self.domains.is_empty()
                || self
                    .domains
                    .iter()
                    .any(|(matcher, invert)| matcher.contains_with_inversion(name, *invert)))
    }
}

pub(crate) struct DnsOutbound {
    rules: Vec<Rule>,
    network: Option<Network>,
    address: Option<Address>,
    port: Port,
    idle: Duration,
    stream: Arc<MemoryStreamConfig>,
    strategy: DomainStrategy,
}

impl DnsOutbound {
    pub(crate) fn new(
        config: Config,
        idle: Duration,
        stream: MemoryStreamConfig,
        strategy: DomainStrategy,
        geo: &mut GeoAssets<'_>,
    ) -> SettingsResult<Self> {
        let rewrite = config.rewrite_server.unwrap_or_default();
        let network = match ProtoNetwork::try_from(rewrite.network)? {
            ProtoNetwork::Unknown => None,
            ProtoNetwork::Tcp => Some(Network::Tcp),
            ProtoNetwork::Udp => Some(Network::Udp),
            other => return Err(format!("unsupported DNS rewrite network {other:?}").into()),
        };
        Ok(Self {
            rules: config
                .rule
                .into_iter()
                .enumerate()
                .map(|(index, rule)| {
                    Rule::new(rule, geo).map_err(|error| format!("DNS rule #{index}: {error}"))
                })
                .collect::<Result<_, _>>()?,
            network,
            address: rewrite.address.map(parse_address).transpose()?,
            port: Port::try_from(rewrite.port)?,
            idle,
            stream: Arc::new(stream),
            strategy,
        })
    }

    fn action(&self, qtype: RecordType, name: &str) -> (RuleAction, RCode) {
        let name = name.trim_end_matches('.');
        if let Some(rule) = self.rules.iter().find(|rule| rule.matches(qtype, name)) {
            return (rule.action, rule.rcode);
        }
        let action = match qtype {
            RecordType::A | RecordType::AAAA => RuleAction::Hijack,
            _ => RuleAction::Return,
        };
        (action, RCode::NO_ERROR)
    }

    fn rewrite(&self, target: &Destination) -> Destination {
        Destination {
            network: self.network.unwrap_or(target.network),
            address: self.address.as_ref().unwrap_or(&target.address).clone(),
            port: if self.port.get() == 0 {
                target.port
            } else {
                self.port
            },
        }
    }

    async fn respond(
        &self,
        connector: &RoutedConnector,
        target: &Destination,
        packet: &[u8],
    ) -> Option<Vec<u8>> {
        if packet.len() > FRAME_LIMIT {
            return None;
        }
        if dns::is_upstream_query() {
            return self.forward(connector, target, packet).await.ok();
        }
        let query = Message::parse(packet).ok()?;
        let [question] = query.questions.as_slice() else {
            return None;
        };
        if query.header.is_response() || query.header.is_truncated() || query.header.opcode() != 0 {
            return None;
        }

        let (action, mut rcode) = self.action(question.qtype, question.name.as_str());
        let limit = if target.network == Network::Udp {
            query
                .additionals
                .iter()
                .find(|record| matches!(record.data, RecordData::Opt(_)))
                .map_or(512, |record| {
                    usize::from(record.class.0).clamp(512, FRAME_LIMIT)
                })
        } else {
            FRAME_LIMIT
        };
        if action == RuleAction::Hijack
            && question.qtype == RecordType::PTR
            && let Some(holder) = &connector.dispatcher.fake_dns
        {
            return match fakedns::build_response(holder.as_ref(), &query) {
                Ok(response) => encode_response(response, packet, limit).ok(),
                Err(_) => synthesize(query, packet, RCode::SERV_FAIL, Vec::new(), 0, limit).ok(),
            };
        }
        let (addresses, ttl) = match action {
            RuleAction::Drop => return None,
            RuleAction::Direct => return self.forward(connector, target, packet).await.ok(),
            RuleAction::Hijack
                if question.class == RecordClass::IN
                    && matches!(question.qtype, RecordType::A | RecordType::AAAA) =>
            {
                rcode = RCode::NO_ERROR;
                let result = connector
                    .dispatcher
                    .dns
                    .resolve_record(&question.name, question.qtype)
                    .await;
                match result {
                    Ok(result) => result,
                    Err(error) => {
                        if let DnsError::FakeDns(error) = &error {
                            let _ = connector.logger.log(Level::Warning, error);
                        }
                        rcode = match error {
                            DnsError::ResponseCode(code) if code.0 <= 15 => code,
                            DnsError::NoRecords => RCode::NO_ERROR,
                            _ => RCode::SERV_FAIL,
                        };
                        (Vec::new(), 0)
                    }
                }
            }
            RuleAction::Return | RuleAction::Hijack => (Vec::new(), 0),
        };
        synthesize(query, packet, rcode, addresses, ttl, limit).ok()
    }

    async fn forward(
        &self,
        connector: &RoutedConnector,
        target: &Destination,
        packet: &[u8],
    ) -> Result<Vec<u8>, ProxyError> {
        let destination = self.rewrite(target);
        // One exchange per socket keeps late datagrams and responses from a
        // timed-out exchange from attaching to a later request.
        if destination.network == Network::Udp {
            let socket = connector
                .connect_packet(self.stream.clone(), destination, self.strategy)
                .await?;
            socket.send(packet).await?;
            let mut response = vec![0; FRAME_LIMIT + 1];
            let size = socket.recv_from(&mut response).await?.0;
            if size > FRAME_LIMIT {
                return Err(ProxyError::InvalidMessage("DNS response too large"));
            }
            response.truncate(size);
            Ok(response)
        } else {
            let mut stream = connector
                .connect_stream(self.stream.clone(), destination, self.strategy)
                .await?;
            write_frame(&mut stream, packet).await?;
            Ok(read_frame(&mut stream).await?)
        }
    }

    fn responses(
        &self,
        connector: &RoutedConnector,
        target: &Destination,
        packets: impl Stream<Item = Vec<u8>>,
    ) -> impl Stream<Item = Vec<u8>> {
        packets
            .map(move |packet| async move {
                timeout(self.idle, self.respond(connector, target, &packet))
                    .await
                    .ok()
                    .flatten()
            })
            // A silent upstream must not hold up unrelated queries on the
            // same TCP stream or in the same UDP association.
            .buffer_unordered(IN_FLIGHT)
            .filter_map(ready)
    }

    pub(crate) fn tcp(
        self: &Arc<Self>,
        connector: RoutedConnector,
        target: Destination,
    ) -> BoxStream {
        let (stream, worker) = tokio::io::duplex(FRAME_LIMIT + 2);
        let handler = self.clone();
        let own_link = dns::is_upstream_query();
        let task = tokio::spawn(async move {
            let exchange = async {
                let (reader, mut writer) = tokio::io::split(worker);
                let idle = handler.idle;
                let packets = stream::unfold(reader, |mut reader| async move {
                    let packet = timeout(idle, read_frame(&mut reader)).await.ok()?.ok()?;
                    Some((packet, reader))
                });
                let responses = handler.responses(&connector, &target, packets);
                tokio::pin!(responses);
                while let Some(response) = responses.next().await {
                    timeout(handler.idle, write_frame(&mut writer, &response)).await??;
                }
                Ok::<_, io::Error>(())
            };
            let exchange = async {
                if own_link {
                    dns::UPSTREAM_QUERY.scope((), exchange).await
                } else {
                    exchange.await
                }
            };
            tokio::select! {
                () = connector.cancel.cancelled() => {}
                _ = exchange => {}
            }
        });
        Box::new(DnsStream { stream, task })
    }

    pub(crate) fn udp(
        self: &Arc<Self>,
        connector: RoutedConnector,
        target: Destination,
        source: Destination,
        traffic: Traffic,
    ) -> Box<dyn UdpSession> {
        let (requests, incoming) = mpsc::channel::<Vec<u8>>(UDP_QUEUE);
        let (outgoing, replies) = mpsc::channel(UDP_QUEUE);
        let handler = self.clone();
        let own_link = dns::is_upstream_query();
        let task = tokio::spawn(async move {
            let exchange = async {
                let idle = handler.idle;
                let packets = stream::unfold(incoming, |mut incoming| async move {
                    let packet = timeout(idle, incoming.recv()).await.ok()??;
                    Some((packet, incoming))
                });
                let responses = handler.responses(&connector, &target, packets);
                tokio::pin!(responses);
                while let Some(response) = responses.next().await {
                    // Datagram queues are bounded; overflow behaves like a packet drop.
                    let _ = outgoing.try_send(response);
                }
            };
            let exchange = async {
                if own_link {
                    dns::UPSTREAM_QUERY.scope((), exchange).await;
                } else {
                    exchange.await;
                }
            };
            tokio::select! {
                () = connector.cancel.cancelled() => {}
                () = exchange => {}
            }
        });
        Box::new(DnsDatagrams {
            requests,
            replies: Mutex::new(replies),
            source,
            traffic,
            task,
        })
    }
}

fn synthesize(
    mut query: Message,
    request: &[u8],
    rcode: RCode,
    addresses: Vec<IpAddr>,
    ttl: u32,
    limit: usize,
) -> Result<Vec<u8>, DnsError> {
    const AUTHORITATIVE: u16 = 0x0400;
    const RECURSION_AVAILABLE: u16 = 0x0080;
    let question = &query.questions[0];
    let name = &question.name;
    let class = question.class;
    query.header.flags = Header::RESPONSE
        | Header::RECURSION_DESIRED
        | AUTHORITATIVE
        | RECURSION_AVAILABLE
        | rcode.0;
    query.answers = addresses
        .into_iter()
        .map(|ip| Record {
            name: name.clone(),
            class,
            ttl,
            data: match ip {
                IpAddr::V4(ip) => RecordData::A(ip),
                IpAddr::V6(ip) => RecordData::Aaaa(ip),
            },
        })
        .collect();
    query.authorities.clear();
    query.additionals.clear();
    encode_response(query, request, limit)
}

fn encode_response(mut query: Message, request: &[u8], limit: usize) -> Result<Vec<u8>, DnsError> {
    // Keep the first question's exact spelling (the parser folds ASCII case).
    let name = query.questions[0].name.as_str();
    let name_len = name.len() + usize::from(name != ".");
    let name_range = 12..12 + name_len;
    let mut bytes = match query.to_bytes() {
        Ok(bytes) if bytes.len() <= limit => bytes,
        Ok(_) | Err(DnsError::MessageTooLarge) => {
            query.answers.clear();
            query.header.flags |= Header::TRUNCATED;
            query.to_bytes()?
        }
        Err(error) => return Err(error),
    };
    if let Some(raw) = request.get(name_range.clone())
        && raw.eq_ignore_ascii_case(&bytes[name_range.clone()])
    {
        bytes[name_range].copy_from_slice(raw);
    }
    Ok(bytes)
}

async fn read_frame(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let size = usize::from(stream.read_u16().await?);
    if size > FRAME_LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS frame too large",
        ));
    }
    let mut bytes = vec![0; size];
    stream.read_exact(&mut bytes).await?;
    Ok(bytes)
}

async fn write_frame(stream: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> io::Result<()> {
    stream.write_u16(bytes.len() as u16).await?;
    stream.write_all(bytes).await?;
    stream.flush().await
}

struct DnsStream {
    stream: DuplexStream,
    task: JoinHandle<()>,
}

impl Drop for DnsStream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl AsyncRead for DnsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for DnsStream {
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

impl AsyncStream for DnsStream {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(None)
    }

    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(None)
    }
}

struct DnsDatagrams {
    requests: mpsc::Sender<Vec<u8>>,
    replies: Mutex<mpsc::Receiver<Vec<u8>>>,
    source: Destination,
    traffic: Traffic,
    task: JoinHandle<()>,
}

impl Drop for DnsDatagrams {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[async_trait]
impl UdpSession for DnsDatagrams {
    async fn send(&self, payload: &[u8]) -> Result<(), ProxyError> {
        self.traffic.written(payload.len());
        if payload.len() <= FRAME_LIMIT {
            match self.requests.try_reserve() {
                Ok(permit) => permit.send(payload.to_vec()),
                Err(mpsc::error::TrySendError::Full(_)) => {}
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Err(io::Error::from(io::ErrorKind::BrokenPipe).into());
                }
            }
        }
        Ok(())
    }

    async fn recv(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr), ProxyError> {
        let ip = match self.source.address {
            Address::Ipv4(ip) => IpAddr::V4(ip),
            Address::Ipv6(ip) => IpAddr::V6(ip),
            _ => {
                return Err(ProxyError::Unsupported(
                    "UDP source address is not an IP address",
                ));
            }
        };
        let (size, _) = self.recv_from(buffer).await?;
        Ok((size, SocketAddr::new(ip, self.source.port.get())))
    }

    async fn recv_from(&self, buffer: &mut [u8]) -> Result<(usize, Destination), ProxyError> {
        let packet = self
            .replies
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
        let size = packet.len().min(buffer.len());
        buffer[..size].copy_from_slice(&packet[..size]);
        self.traffic.read(size);
        Ok((size, self.source.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xrustcore_proto::xray::common::geodata::{Domain, DomainRule, domain, domain_rule};
    use xrustcore_util::PlatformEnv;

    #[test]
    fn rules_match_qtype_and_whole_suffix_labels() {
        let env = PlatformEnv::default();
        let mut geo = GeoAssets::new(&env);
        let rule = Rule::new(
            DnsRuleConfig {
                action: RuleAction::Return.into(),
                q_type: vec![28, 1, 28],
                domain: vec![DomainRule {
                    value: Some(domain_rule::Value::Custom(Domain {
                        r#type: domain::Type::Domain.into(),
                        value: "eXample.test.".into(),
                        ..Default::default()
                    })),
                }],
                r_code: 5,
            },
            &mut geo,
        )
        .unwrap();
        assert_eq!(rule.qtypes, [1, 28]);
        assert_eq!(rule.action, RuleAction::Return);
        assert_eq!(rule.rcode, RCode::REFUSED);
        assert!(rule.matches(RecordType::A, "sub.EXAMPLE.test"));
        assert!(rule.matches(RecordType::AAAA, "example.test"));
        assert!(!rule.matches(RecordType::AAAA, "otherexample.test"));
        assert!(!rule.matches(RecordType::TXT, "example.test"));
    }

    #[test]
    fn response_roundtrip_preserves_question_and_truncates_at_packet_limit() {
        let mut query = Message::query("a.test", RecordType::AAAA).unwrap();
        query.header.id = 1234;
        let mut request = query.to_bytes().unwrap();
        request[13] = b'A';
        let addresses = vec!["2001:db8::1".parse().unwrap(); 50];
        let full = synthesize(
            query.clone(),
            &request,
            RCode::NO_ERROR,
            addresses.clone(),
            20,
            FRAME_LIMIT,
        )
        .unwrap();
        let response = Message::parse(&full).unwrap();
        assert_eq!(response.header.id, 1234);
        assert_eq!(response.questions, query.questions);
        assert_eq!(response.answers.len(), 50);
        assert_eq!(response.answers[0].ttl, 20);
        assert!(!response.header.is_truncated());
        assert_eq!(full[13], b'A');

        let short = synthesize(query, &request, RCode::NO_ERROR, addresses, 20, 512).unwrap();
        let response = Message::parse(&short).unwrap();
        assert!(response.header.is_truncated());
        assert!(response.answers.is_empty());
        assert_eq!(response.questions.len(), 1);
        assert_eq!(short[13], b'A');
    }
}
