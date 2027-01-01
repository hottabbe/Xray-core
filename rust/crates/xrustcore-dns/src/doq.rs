use std::{fmt, net::SocketAddr, sync::Arc, time::Duration};

use tokio::sync::Mutex;
use xrustcore_net::Destination;

use crate::{DnsError, tls, upstream::Bootstrap};

const DOQ_ALPN: &[u8] = b"doq";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);

struct QuicConn {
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
    bootstrap: Arc<Bootstrap>,
    state: Mutex<Option<QuicConn>>,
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
    pub(crate) async fn close_connection(&self) {
        self.state.lock().await.take();
    }

    pub(crate) fn new(
        destination: Destination,
        config: quinn::ClientConfig,
        bootstrap: Arc<Bootstrap>,
    ) -> Result<Self, DnsError> {
        let server_name = tls::server_name_text(&destination.address)?;
        // Validate early so malformed names fail at configuration time.
        let _ = tls::server_name(&destination.address)?;
        Ok(Self {
            destination,
            server_name,
            config,
            bootstrap,
            state: Mutex::new(None),
        })
    }

    /// Sends one RFC 9250 query on a new bidirectional stream and returns the
    /// DNS response payload. The caller parses and validates the message.
    pub(crate) async fn query(&self, query: &[u8], timeout: Duration) -> Result<Vec<u8>, DnsError> {
        let length = u16::try_from(query.len()).map_err(|_| DnsError::MessageTooLarge)?;
        let mut frame = Vec::with_capacity(2 + query.len());
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(query);

        let conn = self.acquire(timeout).await?;
        // A reset or truncated response only fails this stream. Closing
        // the connection would also discard unrelated in-flight queries.
        exchange_quic(&conn, &frame).await
    }

    async fn acquire(&self, timeout: Duration) -> Result<quinn::Connection, DnsError> {
        let mut state = self.state.lock().await;
        if let Some(connection) = state.as_ref()
            && connection.conn.close_reason().is_none()
        {
            return Ok(connection.conn.clone());
        }
        state.take();
        // Go retries opening a new connection, not a query on an open stream.
        let (conn, endpoint) = match self.connect(timeout).await {
            Ok(connection) => connection,
            Err(_) => self.connect(timeout).await?,
        };
        *state = Some(QuicConn {
            endpoint,
            conn: conn.clone(),
        });
        Ok(conn)
    }

    async fn connect(
        &self,
        timeout: Duration,
    ) -> Result<(quinn::Connection, quinn::Endpoint), DnsError> {
        let addresses = self.bootstrap.resolve(&self.destination).await?;
        let budget = (timeout / u32::try_from(addresses.len()).unwrap_or(u32::MAX).max(1))
            .min(HANDSHAKE_TIMEOUT);
        let mut last = None;
        for &peer in addresses.iter() {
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
            let conn = match tokio::time::timeout(budget, connecting).await {
                Ok(Ok(conn)) => conn,
                Ok(Err(error)) => {
                    last = Some(DnsError::Quic(error.to_string()));
                    continue;
                }
                Err(_) => {
                    last = Some(DnsError::Timeout);
                    continue;
                }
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
