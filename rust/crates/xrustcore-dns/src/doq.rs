use std::{
    fmt,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio::sync::Mutex;
use xrustcore_net::{Address, Destination};

use crate::{DnsError, tls};

const DOQ_ALPN: &[u8] = b"doq";

struct QuicConn {
    id: u64,
    endpoint: quinn::Endpoint,
    conn: quinn::Connection,
}

impl Drop for QuicConn {
    fn drop(&mut self) {
        self.endpoint.close(0u32.into(), b"");
        self.conn.close(0u32.into(), b"");
    }
}

/// DNS-over-QUIC client with a single cached connection per nameserver.
pub(crate) struct QuicClient {
    destination: Destination,
    server_name: String,
    config: quinn::ClientConfig,
    state: Mutex<Option<QuicConn>>,
    next_id: AtomicU64,
}

impl fmt::Debug for QuicClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicClient")
            .field("destination", &self.destination)
            .field("server_name", &self.server_name)
            .finish()
    }
}

impl QuicClient {
    pub(crate) fn new(
        destination: Destination,
        config: quinn::ClientConfig,
    ) -> Result<Self, DnsError> {
        let server_name = tls::server_name_text(&destination.address)?;
        // Validate early so malformed names fail at configuration time.
        let _ = tls::server_name(&destination.address)?;
        Ok(Self {
            destination,
            server_name,
            config,
            state: Mutex::new(None),
            next_id: AtomicU64::new(0),
        })
    }

    /// Sends one RFC 9250 query on a new bidirectional stream and returns the
    /// DNS response payload. The caller parses and validates the message.
    pub(crate) async fn query(&self, query: &[u8], timeout: Duration) -> Result<Vec<u8>, DnsError> {
        let length = u16::try_from(query.len()).map_err(|_| DnsError::MessageTooLarge)?;
        let mut frame = Vec::with_capacity(2 + query.len());
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(query);

        if let Some((id, conn)) = self.cached().await {
            match exchange_quic(&conn, &frame).await {
                Ok(reply) => return Ok(reply),
                Err(DnsError::Quic(_)) => self.invalidate(id).await,
                Err(error) => return Err(error),
            }
        }

        let mut last = None;
        for _ in 0..2 {
            let (conn, endpoint) = self.connect(timeout).await?;
            let id = self.store(conn.clone(), endpoint).await;
            match exchange_quic(&conn, &frame).await {
                Ok(reply) => return Ok(reply),
                Err(error @ DnsError::Quic(_)) => {
                    self.invalidate(id).await;
                    last = Some(error);
                }
                Err(error) => return Err(error),
            }
        }
        Err(last.unwrap_or(DnsError::Quic(String::from(
            "DNS over QUIC connection failed",
        ))))
    }

    async fn cached(&self) -> Option<(u64, quinn::Connection)> {
        let mut state = self.state.lock().await;
        let active = state
            .as_ref()
            .is_some_and(|connection| connection.conn.close_reason().is_none());
        if !active {
            state.take();
            return None;
        }
        state
            .as_ref()
            .map(|connection| (connection.id, connection.conn.clone()))
    }

    async fn store(&self, conn: quinn::Connection, endpoint: quinn::Endpoint) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        let mut state = self.state.lock().await;
        *state = Some(QuicConn { id, endpoint, conn });
        id
    }

    async fn invalidate(&self, id: u64) {
        let mut state = self.state.lock().await;
        if state.as_ref().is_some_and(|connection| connection.id == id) {
            state.take();
        }
    }

    async fn connect(
        &self,
        timeout: Duration,
    ) -> Result<(quinn::Connection, quinn::Endpoint), DnsError> {
        let addresses = resolve(&self.destination).await?;
        let mut last = None;
        for peer in addresses {
            let local = if peer.is_ipv4() {
                SocketAddr::from(([0, 0, 0, 0], 0))
            } else {
                SocketAddr::from(([0u16; 8], 0))
            };
            let socket = match std::net::UdpSocket::bind(local) {
                Ok(socket) => socket,
                Err(error) => {
                    last = Some(DnsError::Io(error));
                    continue;
                }
            };
            let endpoint = match quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                None,
                socket,
                Arc::new(quinn::TokioRuntime),
            ) {
                Ok(endpoint) => endpoint,
                Err(error) => {
                    last = Some(DnsError::Io(error));
                    continue;
                }
            };
            let connecting =
                match endpoint.connect_with(self.config.clone(), peer, &self.server_name) {
                    Ok(connecting) => connecting,
                    Err(error) => {
                        last = Some(DnsError::Quic(error.to_string()));
                        continue;
                    }
                };
            let conn = match tokio::time::timeout(timeout, connecting).await {
                Ok(Ok(conn)) => conn,
                Ok(Err(error)) => {
                    last = Some(DnsError::Quic(error.to_string()));
                    continue;
                }
                Err(_) => return Err(DnsError::Timeout),
            };
            let alpn = conn
                .handshake_data()
                .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
                .and_then(|data| data.protocol);
            if alpn.as_deref() != Some(DOQ_ALPN) {
                conn.close(0u32.into(), b"");
                return Err(DnsError::Quic(format!(
                    "unexpected DoQ ALPN protocol {alpn:?}"
                )));
            }
            return Ok((conn, endpoint));
        }
        Err(last.unwrap_or_else(|| DnsError::Quic(String::from("no usable DNS over QUIC address"))))
    }
}

async fn resolve(destination: &Destination) -> Result<Vec<SocketAddr>, DnsError> {
    let port = destination.port.get();
    match &destination.address {
        Address::Ipv4(ip) => Ok(vec![SocketAddr::new((*ip).into(), port)]),
        Address::Ipv6(ip) => Ok(vec![SocketAddr::new((*ip).into(), port)]),
        Address::Domain(host) => Ok(tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(DnsError::Io)?
            .collect()),
        Address::Unix(_) => Err(DnsError::InvalidNameServer),
    }
}

async fn exchange_quic(conn: &quinn::Connection, frame: &[u8]) -> Result<Vec<u8>, DnsError> {
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|error| DnsError::Quic(error.to_string()))?;
    send.write_all(frame)
        .await
        .map_err(|error| DnsError::Quic(error.to_string()))?;
    send.finish()
        .map_err(|error| DnsError::Quic(error.to_string()))?;
    let mut length = [0u8; 2];
    recv.read_exact(&mut length)
        .await
        .map_err(|error| DnsError::Quic(error.to_string()))?;
    let length = usize::from(u16::from_be_bytes(length));
    if length == 0 {
        return Err(DnsError::Truncated);
    }
    let mut response = vec![0; length];
    recv.read_exact(&mut response)
        .await
        .map_err(|error| DnsError::Quic(error.to_string()))?;
    Ok(response)
}
