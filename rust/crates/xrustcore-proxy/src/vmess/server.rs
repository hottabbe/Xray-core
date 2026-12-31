//! Asynchronous VMess TCP, UDP and Mux server handler.
//!
//! Handles one accepted stream (plain TCP, or a stream wrapped in TLS/REALITY
//! outside this crate) following Go `proxy/vmess/inbound` and
//! `proxy/vmess/encoding/server.go`:
//!
//! 1. Read the 16-byte AuthID and match it against every configured user's
//!    command key, checking the CRC32, the ±120 s timestamp window and the
//!    shared AuthID replay cache.
//! 2. Stream the AEAD request header length, connection nonce and payload,
//!    decode the plaintext header with FNV-1a validation and reject replayed
//!    `(user, bodyKey, bodyIV)` session triples.
//! 3. Dispatch by command:
//!    - TCP (`0x01`): dial the destination (optionally after payload
//!      inspection), write the AEAD response header and relay both directions
//!      as a [`VmessStream`] with half-close support.
//!    - UDP (`0x02`): dispatch to the destination through the configured UDP
//!      connector or a direct socket, and relay one datagram per VMess chunk.
//!    - Mux (`0x03`): write the AEAD response header and serve the decrypted
//!      body stream as a `mux.cool` carrier (`VmessStream`), optionally with
//!      UDP/XUDP sessions via the configured connector.
//!
//! Legacy MD5 authentication, the deterministic drainer and reverse mux
//! are not implemented.

use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, join, split},
    net::{TcpListener, UdpSocket},
};
use xrustcore_mux::{BoxUdpSession, MuxServer, serve_mux};
use xrustcore_net::{Address, Destination, Network, SocketError};
use xrustcore_transport::PrefixedStream;

use super::aead::{
    AUTH_ID_LEN, AuthIdData, CONNECTION_NONCE_LEN, open_aead_request_header_length,
    open_aead_request_header_payload,
};
use super::body::{VmessBodyKeys, VmessBodyReader, VmessBodyWriter};
use super::config::{VmessServerConfig, VmessUser};
use super::drain::BehaviorSeedLimitedDrainer;
use super::header::decode_request_header_plain;
use super::replay::VmessSessionId;
use super::stream::{VmessReadHalf, VmessStream, VmessWriteHalf};
use super::udp::{VmessPacketReader, VmessPacketWriter};
use super::{
    MAX_REQUEST_PLAINTEXT_HEADER_LEN, RequestCommand, RequestHeader, ResponseHeader,
    ResponseOption, VmessError, decode_auth_id, encode_response_header, unix_timestamp_secs,
    validate_auth_id_time,
};
use crate::connector::ProxyMuxConnector;
use crate::vless::policy::{PolicyTimeouts, relay_tcp_policy};
use crate::{Connector, ProxyError, timed};

const AEAD_LENGTH_CIPHERTEXT_LEN: usize = 2 + super::AEAD_TAG_LEN;

/// Handles one VMess client connection.
///
/// The request header is read incrementally under `handshake_timeout`. After
/// user authentication, replay checks and option validation:
///
/// - TCP dials the target through `connector`, writes the AEAD response
///   header and relays both directions as a [`VmessStream`]. If the connector
///   inspects payload, the response is sent before dialing so clients that
///   wait for it can begin sending target traffic.
/// - UDP uses the configured UDP connector, or binds a direct socket to send
///   to the request destination. It writes the AEAD response header and relays
///   datagrams one per VMess body chunk (Go `TransferTypePacket`). Empty and
///   oversized replies are skipped like Go's packet writer.
/// - Mux writes the AEAD response header and serves the decrypted body stream
///   with `xrustcore-mux`. TCP logical streams use `connector`; UDP/XUDP
///   sessions use `config.udp_connector` when configured, otherwise receive
///   `End(Error)`.
///
/// Bytes following the request header (early data) are not buffered by the
/// header reader and are consumed by the body decoder. Dropping the returned
/// future closes the client and target streams and cancels any in-flight dial.
pub async fn handle_vmess<S, C>(
    mut stream: S,
    connector: Arc<C>,
    config: &VmessServerConfig,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    C: Connector + ?Sized + 'static,
{
    let parsed = timed(
        config.handshake_timeout,
        "VMess handshake",
        read_request_header(&mut stream, config),
    )
    .await?;

    let RequestHeader {
        body_key,
        body_iv,
        response_header,
        option,
        security,
        command,
        destination,
        ..
    } = parsed.header;

    // Validate the body option combination and prepare state machines before
    // dialing so malformed options fail without touching the target.
    let request_keys = VmessBodyKeys::request(body_key, body_iv);
    let response_keys = VmessBodyKeys::response(body_key, body_iv);
    let decoder = VmessBodyReader::new(security, option, &request_keys)?;
    let writer = VmessBodyWriter::new(security, option, &response_keys)?;
    let user = &config.users[parsed.user_index];
    user.lifecycle
        .relay(async move {
            connector.authenticated(user.email.as_deref(), user.level, None);

            match command {
                RequestCommand::Tcp => {
                    let response = ResponseHeader {
                        response_header,
                        option: ResponseOption::NONE,
                    };
                    let mut response_wire = Vec::with_capacity(AEAD_LENGTH_CIPHERTEXT_LEN + 4 + 16);
                    encode_response_header(
                        &response,
                        response_keys.payload_key(),
                        response_keys.payload_iv(),
                        &mut response_wire,
                    )?;
                    let (read_inner, mut write_inner) = split(stream);
                    let mut reader = VmessReadHalf::new(read_inner, decoder);
                    let mut prefix = Vec::new();
                    let early_response = connector.inspects_payload();
                    if early_response {
                        write_response(&mut write_inner, &response_wire, config).await?;
                    }

                    let target = timed(
                        config.handshake_timeout,
                        "dial",
                        connector.connect_with_payload(destination, &mut reader, &mut prefix),
                    )
                    .await?;
                    if !early_response {
                        write_response(&mut write_inner, &response_wire, config).await?;
                    }
                    let writer = VmessWriteHalf::new(write_inner, writer, true);
                    let vmess = PrefixedStream::new(prefix, join(reader, writer));

                    relay_tcp_policy(vmess, target, config.policy_timeouts(), "relay").await
                }
                RequestCommand::Udp => {
                    if destination.network != Network::Udp {
                        return Err(ProxyError::Unsupported("VMess UDP destination"));
                    }
                    let target = timed(config.handshake_timeout, "dial", async {
                        match &config.udp_connector {
                            Some(connector) => Ok(UdpTarget::Routed(
                                connector.connect_udp(destination.clone()).await?,
                            )),
                            None => {
                                let (socket, peer) = open_udp_socket(&destination).await?;
                                Ok(UdpTarget::Direct(socket, peer))
                            }
                        }
                    })
                    .await?;

                    write_response_header(
                        &mut stream,
                        config.handshake_timeout,
                        &response_keys,
                        response_header,
                    )
                    .await?;

                    let (read_inner, write_inner) = split(stream);
                    let packet_reader = VmessPacketReader::new(read_inner, decoder);
                    let packet_writer = VmessPacketWriter::new(write_inner, writer, true);
                    relay_udp(
                        packet_reader,
                        packet_writer,
                        target,
                        destination,
                        config.policy_timeouts(),
                    )
                    .await
                }
                RequestCommand::Mux => {
                    write_response_header(
                        &mut stream,
                        config.handshake_timeout,
                        &response_keys,
                        response_header,
                    )
                    .await?;

                    let (read_inner, write_inner) = split(stream);
                    let vmess = VmessStream::from_halves(
                        VmessReadHalf::new(read_inner, decoder),
                        VmessWriteHalf::new(write_inner, writer, true),
                    );
                    let mux_connector = Arc::new(ProxyMuxConnector::new(Arc::clone(&connector)));
                    let udp_connector = config.udp_connector.as_ref().map(|connector| {
                        crate::account::scoped_mux_udp(connector.clone(), &user.lifecycle)
                    });
                    match (&udp_connector, &config.xudp) {
                        (Some(udp_connector), Some(xudp)) => {
                            MuxServer::new_with_udp_and_manager(
                                mux_connector,
                                Arc::clone(udp_connector),
                                config.mux.clone(),
                                Arc::clone(xudp),
                            )
                            .serve(vmess)
                            .await?;
                        }
                        (Some(udp_connector), None) => {
                            MuxServer::new_with_udp(
                                mux_connector,
                                Arc::clone(udp_connector),
                                config.mux.clone(),
                            )
                            .serve(vmess)
                            .await?;
                        }
                        (None, _) => {
                            serve_mux(vmess, mux_connector, config.mux.clone()).await?;
                        }
                    }
                    Ok(())
                }
            }
        })
        .await
}

async fn write_response(
    stream: &mut (impl AsyncWrite + Unpin),
    wire: &[u8],
    config: &VmessServerConfig,
) -> Result<(), ProxyError> {
    timed(config.handshake_timeout, "VMess response", async {
        stream.write_all(wire).await?;
        stream.flush().await?;
        Ok(())
    })
    .await
}

/// Accepts TCP connections on `listener` and serves each with
/// [`handle_vmess`].
///
/// Per-connection errors are dropped after closing the stream. Dropping the
/// returned future aborts all spawned connection tasks and stops accepting.
pub async fn serve_vmess<C>(
    listener: TcpListener,
    connector: Arc<C>,
    config: Arc<VmessServerConfig>,
) -> Result<(), ProxyError>
where
    C: Connector + ?Sized + 'static,
{
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, _) = accepted.map_err(ProxyError::Io)?;
                let connector = Arc::clone(&connector);
                let config = Arc::clone(&config);
                tasks.spawn(async move {
                    let _ = handle_vmess(stream, connector, &config).await;
                });
            }
            Some(_joined) = tasks.join_next(), if !tasks.is_empty() => {
                // Handlers report errors by closing the connection.
            }
        }
    }
}

async fn write_response_header<S>(
    stream: &mut S,
    timeout: Duration,
    response_keys: &VmessBodyKeys,
    response_header: u8,
) -> Result<(), ProxyError>
where
    S: AsyncWrite + Unpin,
{
    let response = ResponseHeader {
        response_header,
        option: ResponseOption::NONE,
    };
    let mut response_wire = Vec::with_capacity(AEAD_LENGTH_CIPHERTEXT_LEN + 4 + 16);
    encode_response_header(
        &response,
        response_keys.payload_key(),
        response_keys.payload_iv(),
        &mut response_wire,
    )?;
    timed(timeout, "VMess response", async {
        stream.write_all(&response_wire).await?;
        stream.flush().await?;
        Ok::<(), ProxyError>(())
    })
    .await
}

/// Relays VMess UDP packets between the body stream and one fixed UDP peer.
///
/// Each received chunk is one datagram sent to the fixed destination; each reply is
/// encoded as one VMess chunk back to the client. Empty and oversized replies
/// are skipped like Go's packet writer. A final empty chunk or clean EOF ends
/// the session; errors close both directions.
async fn relay_udp<R, W>(
    mut reader: VmessPacketReader<R>,
    mut writer: VmessPacketWriter<W>,
    target: UdpTarget,
    destination: Destination,
    timeouts: PolicyTimeouts,
) -> Result<(), ProxyError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let max_payload = writer.max_payload_len();
    // One extra byte distinguishes an oversized datagram (truncated to the
    // buffer length) from the largest payload the VMess packet writer accepts.
    let mut recv_buf = vec![0u8; max_payload.saturating_add(1).max(1)];
    let mut timeout = timeouts.connection_idle;
    let mut uplink_open = true;
    loop {
        let deadline = tokio::time::Instant::now() + timeout;
        tokio::select! {
            biased;
            () = tokio::time::sleep_until(deadline) => {
                if uplink_open {
                    return Err(ProxyError::Timeout("relay"));
                }
                return Ok(());
            }
            packet = reader.recv_packet(), if uplink_open => {
                match packet? {
                    Some(payload) => {
                        if !payload.is_empty() {
                            target.send(&destination, &payload).await?;
                        }
                        timeout = timeouts.connection_idle;
                    }
                    None => {
                        uplink_open = false;
                        timeout = timeouts.downlink_only;
                    }
                }
            }
            received = target.recv(&mut recv_buf) => {
                let length = received?;
                timeout = if uplink_open {
                    timeouts.connection_idle
                } else {
                    timeouts.downlink_only
                };
                if length == 0 || length > max_payload {
                    continue;
                }
                let Some(payload) = recv_buf.get(..length) else {
                    return Err(VmessError::Truncated.into());
                };
                writer.send_packet(payload).await?;
            }
        }
    }
}

enum UdpTarget {
    Direct(UdpSocket, SocketAddr),
    Routed(BoxUdpSession),
}

impl UdpTarget {
    async fn send(&self, destination: &Destination, payload: &[u8]) -> Result<(), ProxyError> {
        match self {
            Self::Direct(socket, peer) => {
                socket.send_to(payload, peer).await?;
            }
            Self::Routed(session) => session.send_to(destination, payload).await?,
        }
        Ok(())
    }

    async fn recv(&self, buf: &mut [u8]) -> Result<usize, ProxyError> {
        match self {
            Self::Direct(socket, _) => Ok(socket.recv_from(buf).await?.0),
            Self::Routed(session) => Ok(session.recv_from(buf).await?.0),
        }
    }
}

async fn open_udp_socket(dest: &Destination) -> Result<(UdpSocket, SocketAddr), ProxyError> {
    if dest.network != Network::Udp {
        return Err(ProxyError::Unsupported("VMess UDP destination"));
    }
    let peer = resolve_udp_peer(dest).await?;
    let local = match peer {
        SocketAddr::V4(_) => SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0),
        SocketAddr::V6(_) => SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0),
    };
    let socket = UdpSocket::bind(local).await?;
    Ok((socket, peer))
}

async fn resolve_udp_peer(dest: &Destination) -> Result<SocketAddr, ProxyError> {
    let port = dest.port.get();
    match &dest.address {
        Address::Ipv4(ip) => Ok(SocketAddr::new((*ip).into(), port)),
        Address::Ipv6(ip) => Ok(normalize_socket_addr(SocketAddr::new((*ip).into(), port))),
        Address::Domain(host) => {
            let addresses = xrustcore_net::system_lookup(host, port)
                .await
                .map_err(|source| {
                    ProxyError::Socket(SocketError::Resolve {
                        destination: dest.clone(),
                        source,
                    })
                })?;
            addresses
                .into_iter()
                .next()
                .map(normalize_socket_addr)
                .ok_or_else(|| ProxyError::Socket(SocketError::NoAddresses(dest.clone())))
        }
        Address::Unix(_) => Err(ProxyError::Socket(SocketError::InvalidEndpoint {
            destination: dest.clone(),
            reason: "expected a UDP IP address or domain",
        })),
    }
}

fn normalize_socket_addr(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(v6) => v6
            .ip()
            .to_ipv4_mapped()
            .map_or(address, |ip| SocketAddr::new(ip.into(), v6.port())),
        SocketAddr::V4(_) => address,
    }
}

struct ParsedRequest {
    header: RequestHeader,
    user_index: usize,
}

async fn read_request_header<S>(
    stream: &mut S,
    config: &VmessServerConfig,
) -> Result<ParsedRequest, ProxyError>
where
    S: AsyncRead + Unpin,
{
    if config.users.is_empty() {
        return Err(ProxyError::Authentication);
    }

    let mut auth_id = [0u8; AUTH_ID_LEN];
    read_exact_header(stream, &mut auth_id).await?;
    let (user_index, timestamp, now) = match find_auth_user(&config.users, &auth_id) {
        Ok(auth) => auth,
        Err(error) => {
            drain_header_failure(stream, config, AUTH_ID_LEN).await;
            return Err(error);
        }
    };
    if !config.accept_auth_id(auth_id, timestamp, now) {
        drain_header_failure(stream, config, AUTH_ID_LEN).await;
        return Err(VmessError::AuthIdReplay.into());
    }

    let cmd_key = config
        .users
        .get(user_index)
        .ok_or(ProxyError::Authentication)?
        .cmd_key();
    let mut length_cipher = [0u8; AEAD_LENGTH_CIPHERTEXT_LEN];
    if let Err(error) = read_exact_header(stream, &mut length_cipher).await {
        // Truncation inside OpenVMessAEADHeader returns shouldDrain=false in
        // Go, so only the buffered AuthID is acknowledged.
        drain_header_failure(stream, config, AUTH_ID_LEN).await;
        return Err(error);
    }
    let mut connection_nonce = [0u8; CONNECTION_NONCE_LEN];
    if let Err(error) = read_exact_header(stream, &mut connection_nonce).await {
        drain_header_failure(stream, config, AUTH_ID_LEN).await;
        return Err(error);
    }

    let length = match open_aead_request_header_length(
        &cmd_key,
        &auth_id,
        &connection_nonce,
        &length_cipher,
    ) {
        Ok(length) => length,
        Err(error) => {
            // Go's OpenVMessAEADHeader acknowledges the length block and
            // nonce before draining on an AEAD decryption failure.
            drain_header_failure(
                stream,
                config,
                AUTH_ID_LEN + AEAD_LENGTH_CIPHERTEXT_LEN + CONNECTION_NONCE_LEN,
            )
            .await;
            return Err(error.into());
        }
    };
    if length > MAX_REQUEST_PLAINTEXT_HEADER_LEN {
        return Err(VmessError::HeaderTooLarge(length).into());
    }
    let mut payload_cipher = vec![0u8; length + super::AEAD_TAG_LEN];
    if let Err(error) = read_exact_header(stream, &mut payload_cipher).await {
        drain_header_failure(stream, config, AUTH_ID_LEN).await;
        return Err(error);
    }
    let plaintext = match open_aead_request_header_payload(
        &cmd_key,
        &auth_id,
        &connection_nonce,
        &payload_cipher,
    ) {
        Ok(plaintext) => plaintext,
        Err(error) => {
            drain_header_failure(
                stream,
                config,
                AUTH_ID_LEN
                    + AEAD_LENGTH_CIPHERTEXT_LEN
                    + CONNECTION_NONCE_LEN
                    + payload_cipher.len(),
            )
            .await;
            return Err(error.into());
        }
    };
    let (header, _) = decode_request_header_plain(&plaintext)?;

    let session = VmessSessionId {
        user: config
            .users
            .get(user_index)
            .ok_or(ProxyError::Authentication)?
            .id,
        key: header.body_key,
        nonce: header.body_iv,
    };
    if !config.accept_session(session, unix_timestamp_secs()?) {
        return Err(VmessError::SessionReplay.into());
    }

    Ok(ParsedRequest { header, user_index })
}

/// Matches the AuthID against every configured user without early exit.
///
/// Returns the last matching user (Go's map overwrites duplicate command
/// keys) and applies the negative-time and ±120 s window checks.
fn find_auth_user(
    users: &[VmessUser],
    auth_id: &[u8; AUTH_ID_LEN],
) -> Result<(usize, i64, i64), ProxyError> {
    let mut matched: Option<(usize, AuthIdData)> = None;
    for (index, user) in users.iter().enumerate() {
        let key = user.cmd_key();
        if let Ok(data) = decode_auth_id(&key, auth_id)
            && user.lifecycle.accepts_authentication()
        {
            matched = Some((index, data));
        }
    }
    let Some((index, data)) = matched else {
        return Err(ProxyError::Authentication);
    };
    let now = unix_timestamp_secs()?;
    validate_auth_id_time(data.time, now)?;
    Ok((index, data.time, now))
}

async fn drain_header_failure<S>(stream: &mut S, config: &VmessServerConfig, acknowledged: usize)
where
    S: AsyncRead + Unpin,
{
    if !config.drain_headers {
        return;
    }
    let mut drainer = BehaviorSeedLimitedDrainer::server(config.behavior_seed() as i64);
    drainer.acknowledge_receive(acknowledged);
    let _ = drainer.drain(stream).await;
}

async fn read_exact_header<S>(stream: &mut S, buffer: &mut [u8]) -> Result<(), ProxyError>
where
    S: AsyncRead + Unpin,
{
    match stream.read_exact(buffer).await {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
            Err(VmessError::Truncated.into())
        }
        Err(error) => Err(error.into()),
    }
}
