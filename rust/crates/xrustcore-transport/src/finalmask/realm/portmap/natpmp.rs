//! RFC 6886 NAT-PMP v0 client used by REALM port mapping.

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Mutex,
    time::Duration,
};

use tokio::{
    net::UdpSocket,
    time::{Instant, timeout_at},
};
use xrustcore_session::CancellationToken;

use super::{Gateway, GatewayFuture, PortMapError};

const VERSION: u8 = 0;
const OPCODE_EXTERNAL_ADDRESS: u8 = 0;
const OPCODE_MAP_UDP: u8 = 1;
const OPCODE_MAP_TCP: u8 = 2;
const MAX_TRIES: u32 = 9;
const INITIAL_RETRY: Duration = Duration::from_millis(250);
const MIN_RANDOM_PORT: u16 = 10000;
const MAX_RANDOM_PORT_EXCLUSIVE: u16 = 65535;

pub(crate) struct NatPmpGateway {
    server: SocketAddr,
    device: IpAddr,
    ports: Mutex<HashMap<u16, u16>>,
}

impl NatPmpGateway {
    pub(crate) fn new(server: SocketAddr) -> Self {
        Self {
            server,
            device: server.ip(),
            ports: Mutex::new(HashMap::new()),
        }
    }
}

fn be_u16(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}

fn be_u32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn protocol_opcode(protocol: &str) -> Result<u8, PortMapError> {
    match protocol {
        "udp" => Ok(OPCODE_MAP_UDP),
        "tcp" => Ok(OPCODE_MAP_TCP),
        other => Err(PortMapError::new(format!("unknown protocol {other}"))),
    }
}

fn mapping_request(opcode: u8, internal_port: u16, external_port: u16, lifetime: u32) -> [u8; 12] {
    let mut request = [0u8; 12];
    request[0] = VERSION;
    request[1] = opcode;
    request[4..6].copy_from_slice(&internal_port.to_be_bytes());
    request[6..8].copy_from_slice(&external_port.to_be_bytes());
    request[8..12].copy_from_slice(&lifetime.to_be_bytes());
    request
}

enum Parsed {
    Valid(Vec<u8>),
    Ignore,
}

fn parse_response(
    request_opcode: u8,
    expected_len: usize,
    response: &[u8],
) -> Result<Parsed, PortMapError> {
    // Ignore truncated, oversized, foreign-version and foreign-opcode packets
    // rather than letting a stray datagram invalidate an active request.
    if response.len() != expected_len
        || response[0] != VERSION
        || response[1] != (request_opcode | 0x80)
    {
        return Ok(Parsed::Ignore);
    }
    let result_code = be_u16(&response[2..4]);
    if result_code != 0 {
        return Err(PortMapError::new(format!(
            "Non-zero result code {result_code}"
        )));
    }
    Ok(Parsed::Valid(response.to_vec()))
}

/// Send one NAT-PMP RPC with Go's exponential retry schedule and source
/// validation. Malformed or spoofed responses are ignored while waiting for
/// the real gateway response.
async fn rpc(
    server: SocketAddr,
    request: &[u8],
    request_opcode: u8,
    expected_len: usize,
    timeout: Duration,
    cancel: CancellationToken,
) -> Result<Vec<u8>, PortMapError> {
    let bind = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind)
        .await
        .map_err(|e| PortMapError::new(format!("NAT-PMP socket failed: {e}")))?;
    let deadline = Instant::now() + timeout;
    let mut tries: u32 = 0;
    let mut buf = [0u8; 64];
    loop {
        if tries >= MAX_TRIES || Instant::now() >= deadline {
            return Err(PortMapError::new("Timed out trying to contact gateway"));
        }
        let shift = tries.min(8);
        let retry_window = INITIAL_RETRY.saturating_mul(1u32 << shift);
        let attempt_end = std::cmp::min(Instant::now() + retry_window, deadline);
        socket
            .send_to(request, server)
            .await
            .map_err(|e| PortMapError::new(format!("NAT-PMP send failed: {e}")))?;
        loop {
            if Instant::now() >= attempt_end {
                break;
            }
            let received = tokio::select! {
                _ = cancel.cancelled() => return Err(PortMapError::new("cancelled")),
                result = timeout_at(attempt_end, socket.recv_from(&mut buf)) => result,
            };
            match received {
                Err(_) => break,
                Ok(Err(e))
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    break;
                }
                Ok(Err(e)) => {
                    return Err(PortMapError::new(format!("NAT-PMP receive failed: {e}")));
                }
                Ok(Ok((n, source))) => {
                    if source != server {
                        continue;
                    }
                    if let Parsed::Valid(response) =
                        parse_response(request_opcode, expected_len, &buf[..n])?
                    {
                        return Ok(response);
                    }
                }
            }
        }
        tries += 1;
    }
}

fn random_external_port() -> u16 {
    fastrand::u16(MIN_RANDOM_PORT..MAX_RANDOM_PORT_EXCLUSIVE)
}

impl Gateway for NatPmpGateway {
    fn kind(&self) -> &'static str {
        "NAT-PMP"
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
            let request = [VERSION, OPCODE_EXTERNAL_ADDRESS];
            let response = rpc(
                self.server,
                &request,
                OPCODE_EXTERNAL_ADDRESS,
                12,
                timeout,
                cancel,
            )
            .await?;
            let octets = [response[8], response[9], response[10], response[11]];
            Ok(IpAddr::V4(Ipv4Addr::from(octets)))
        })
    }

    fn add_port_mapping<'a>(
        &'a self,
        timeout: Duration,
        protocol: &'a str,
        internal_port: u16,
        _description: &'a str,
        lifetime: Duration,
        cancel: CancellationToken,
    ) -> GatewayFuture<'a, u16> {
        Box::pin(async move {
            let opcode = protocol_opcode(protocol)?;
            let lifetime_seconds = lifetime.as_secs().min(u32::MAX as u64) as u32;
            let deadline = Instant::now() + timeout;

            let existing = self
                .ports
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&internal_port)
                .copied();
            let mut last_error = None;
            if let Some(external_port) = existing {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(PortMapError::new("Timed out trying to contact gateway"));
                }
                match self
                    .map_request(
                        opcode,
                        internal_port,
                        external_port,
                        lifetime_seconds,
                        remaining,
                        cancel.clone(),
                    )
                    .await
                {
                    Ok(mapped) => {
                        self.ports
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(internal_port, mapped);
                        return Ok(mapped);
                    }
                    Err(error) => last_error = Some(error),
                }
            }
            for _ in 0..3 {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(last_error.unwrap_or_else(|| {
                        PortMapError::new("Timed out trying to contact gateway")
                    }));
                }
                let external_port = random_external_port();
                match self
                    .map_request(
                        opcode,
                        internal_port,
                        external_port,
                        lifetime_seconds,
                        remaining,
                        cancel.clone(),
                    )
                    .await
                {
                    Ok(mapped) => {
                        self.ports
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(internal_port, mapped);
                        return Ok(mapped);
                    }
                    Err(error) => last_error = Some(error),
                }
            }
            Err(last_error.unwrap_or_else(|| PortMapError::new("add port mapping failed")))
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
            let opcode = protocol_opcode(protocol)?;
            let mapped = self
                .ports
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&internal_port);
            if mapped.is_none() {
                return Ok(());
            }
            // RFC 6886 deletion is a mapping request with lifetime zero.
            let request = mapping_request(opcode, internal_port, 0, 0);
            let response = rpc(self.server, &request, opcode, 16, timeout, cancel).await?;
            let _ = parse_response(opcode, 16, &response)?;
            Ok(())
        })
    }
}

impl NatPmpGateway {
    async fn map_request(
        &self,
        opcode: u8,
        internal_port: u16,
        external_port: u16,
        lifetime_seconds: u32,
        timeout: Duration,
        cancel: CancellationToken,
    ) -> Result<u16, PortMapError> {
        let request = mapping_request(opcode, internal_port, external_port, lifetime_seconds);
        let response = rpc(self.server, &request, opcode, 16, timeout, cancel).await?;
        let _mapped_internal = be_u16(&response[8..10]);
        let mapped_external = be_u16(&response[10..12]);
        let _mapped_lifetime = be_u32(&response[12..16]);
        if mapped_external == 0 {
            return Err(PortMapError::new(
                "NAT-PMP gateway returned invalid external port 0",
            ));
        }
        Ok(mapped_external)
    }
}
