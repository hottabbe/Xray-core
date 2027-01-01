//! Asynchronous Trojan server handler.
//!
//! The handler works on an already accepted stream (plain TCP, or a stream
//! wrapped in TLS/REALITY by the transport layer) and implements the plain
//! TCP command of Go `proxy/trojan/server.go`:
//!
//! 1. Read `hash[56] || CRLF || command || SOCKS address/port || CRLF`
//!    incrementally under the handshake timeout, preserving any early data
//!    that arrived together with the header.
//! 2. Authenticate the 56-byte hash against all configured users in constant
//!    time, then decode and validate the rest with the synchronous codec.
//! 3. Dial the requested TCP destination through [`Connector`] and relay both
//!    directions with half-close support.
//!
//! Invalid protocol prefixes and unknown users can optionally be forwarded to
//! a configured fallback table (SNI/ALPN/path selection, PROXY protocol v1/v2)
//! matching Go Trojan fallback behavior. The UDP command (`0x03`) relays
//! framed datagrams over a routed [`UdpConnector`] when the caller provides
//! one via [`handle_trojan_with_udp_and_fallback_connector`]; the legacy
//! helpers without a UDP connector reject it explicitly.

use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};

use super::config::{TrojanServerConfig, TrojanUser};
use super::udp::{UdpFrameReader, write_udp_frame};
use super::{
    MAX_UDP_PAYLOAD, PASSWORD_HASH_LEN, RequestHeader, TrojanCommand, TrojanError,
    decode_request_header,
};
use crate::{
    Connector, ProxyError,
    relay::copy_with_policy,
    timed,
    udp::{UdpConnector, UdpSession},
    vless::fallback::{
        DirectFallbackConnector, FallbackConnector, FallbackMetadata, FallbackRequest,
        http_request_path_incomplete, relay_fallback, relay_fallback_policy,
    },
    vless::policy::PolicyClock,
};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, WriteHalf},
    sync::Mutex,
    task::JoinSet,
};
use xrustcore_net::{Destination, Network};
use xrustcore_transport::PrefixedStream;

/// Maximum encoded size of a Trojan request header.
///
/// hash (56) + CRLF (2) + command (1) + address type (1) + domain length (1) +
/// domain (255) + port (2) + CRLF (2) = 320 bytes.
pub const MAX_REQUEST_HEADER_LEN: usize = PASSWORD_HASH_LEN + 2 + 1 + 1 + 1 + 255 + 2 + 2;

/// Handles one Trojan client connection without fallback metadata.
///
/// This is equivalent to [`handle_trojan_with_fallback`] with empty SNI,
/// empty ALPN and no peer/local addresses. If `config.fallbacks` is empty no
/// fallback is attempted. Listener ownership and per-connection task
/// management stay with the caller; dropping the returned future closes both
/// streams and cancels any in-flight dial.
pub async fn handle_trojan<S, C>(
    stream: S,
    connector: Arc<C>,
    config: &TrojanServerConfig,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    C: Connector + ?Sized + 'static,
{
    handle_trojan_with_fallback(stream, connector, config, FallbackMetadata::new()).await
}

/// Handles one Trojan client connection with fallback matching metadata.
///
/// Fallback targets are dialed through the supplied connector for TCP targets
/// and through the system Unix dialer for Unix-domain targets. See
/// [`handle_trojan_with_fallback_connector`] to supply a separate fallback
/// dialer.
pub async fn handle_trojan_with_fallback<S, C>(
    stream: S,
    connector: Arc<C>,
    config: &TrojanServerConfig,
    meta: FallbackMetadata,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    C: Connector + ?Sized + 'static,
{
    let direct = DirectFallbackConnector::new(Arc::clone(&connector));
    handle_trojan_with_fallback_connector(stream, connector, config, &direct, meta).await
}

/// Like [`handle_trojan_with_fallback`], but dials fallback targets through
/// the supplied [`FallbackConnector`].
pub async fn handle_trojan_with_fallback_connector<S, C>(
    stream: S,
    connector: Arc<C>,
    config: &TrojanServerConfig,
    fallback_connector: &dyn FallbackConnector,
    meta: FallbackMetadata,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    C: Connector + ?Sized + 'static,
{
    handle_trojan_inner(stream, connector, config, fallback_connector, meta, None).await
}

/// Handles one Trojan connection with both TCP and UDP support.
///
/// `udp_connector` is used for the UDP command (`0x03`); `udp_source` is the
/// accepted TCP peer endpoint reported to the UDP dispatcher as the logical
/// datagram source. The supplied TCP `connector` is still used for the TCP
/// command and for routing metadata/authentication.
pub async fn handle_trojan_with_udp_and_fallback_connector<S, C>(
    stream: S,
    connector: Arc<C>,
    udp_connector: &dyn UdpConnector,
    udp_source: SocketAddr,
    config: &TrojanServerConfig,
    fallback_connector: &dyn FallbackConnector,
    meta: FallbackMetadata,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    C: Connector + ?Sized + 'static,
{
    handle_trojan_inner(
        stream,
        connector,
        config,
        fallback_connector,
        meta,
        Some((udp_connector, udp_source)),
    )
    .await
}

async fn handle_trojan_inner<S, C>(
    mut stream: S,
    connector: Arc<C>,
    config: &TrojanServerConfig,
    fallback_connector: &dyn FallbackConnector,
    meta: FallbackMetadata,
    udp: Option<(&dyn UdpConnector, SocketAddr)>,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    C: Connector + ?Sized + 'static,
{
    let allow_fallback = !config.fallbacks.is_empty();
    let outcome = timed(config.handshake_timeout, "Trojan handshake", async {
        let mut outcome = read_request_header(&mut stream, &config.users, allow_fallback).await?;
        if let HeaderOutcome::Fallback { buffered } = &mut outcome
            && config.fallbacks.has_path()
        {
            // Give a fragmented HTTP request line the same bounded path lookup as VLESS.
            let mut chunk = [0; 64];
            while buffered.len() < 18 || http_request_path_incomplete(buffered) {
                let limit = chunk.len() - buffered.len();
                let n = stream.read(&mut chunk[..limit]).await?;
                if n == 0 {
                    break;
                }
                buffered.extend_from_slice(&chunk[..n]);
            }
        }
        Ok::<_, ProxyError>(outcome)
    })
    .await?;

    let (header, user_index, mut early_data) = match outcome {
        HeaderOutcome::Trojan {
            header,
            user_index,
            early_data,
        } => (header, user_index, early_data),
        HeaderOutcome::Fallback { buffered } => {
            let request = FallbackRequest::from_http_preface(&meta.name, &meta.alpn, &buffered);
            let selected = config.fallbacks.select(&request)?;
            if let Some(policy) = connector.relay_policy(0) {
                return relay_fallback_policy(
                    &mut stream,
                    buffered,
                    selected,
                    fallback_connector,
                    &meta,
                    config.handshake_timeout,
                    policy,
                )
                .await;
            }
            return relay_fallback(
                &mut stream,
                buffered,
                selected,
                fallback_connector,
                &meta,
                config.handshake_timeout,
                config.relay_timeout,
            )
            .await;
        }
    };

    let user = config
        .users
        .get(user_index)
        .ok_or(ProxyError::Authentication)?;

    user.lifecycle
        .relay(async move {
            connector.authenticated(user.email.as_deref(), user.level, None);

            match header.command {
                TrojanCommand::Tcp => {}
                TrojanCommand::Udp => {
                    let Some((udp_connector, udp_source)) = udp else {
                        return Err(ProxyError::Unsupported("Trojan UDP"));
                    };
                    return handle_udp_payload(
                        PrefixedStream::new(early_data, stream),
                        udp_connector,
                        udp_source,
                        config.relay_timeout,
                        connector
                            .relay_policy(user.level)
                            .map(|p| p.connection_idle),
                    )
                    .await;
                }
            }

            let target = timed(
                config.handshake_timeout,
                "dial",
                connector.connect_with_payload(header.destination, &mut stream, &mut early_data),
            )
            .await?;

            let stream = PrefixedStream::new(early_data, stream);
            copy_with_policy(
                stream,
                target,
                connector.relay_policy(user.level),
                config.relay_timeout,
            )
            .await
        })
        .await
}

async fn handle_udp_payload<S>(
    stream: S,
    udp_connector: &dyn UdpConnector,
    source: SocketAddr,
    relay_timeout: Duration,
    connection_idle: Option<Duration>,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let clock = connection_idle.map(PolicyClock::new);
    let relay = relay_udp(stream, udp_connector, source, relay_timeout, clock.clone());
    if let Some(clock) = &clock {
        tokio::select! {
            () = clock.wait() => Err(ProxyError::Timeout("relay")),
            result = relay => result,
        }
    } else {
        relay.await
    }
}

async fn run_udp_responses<S>(
    session: Arc<dyn UdpSession>,
    write: Arc<Mutex<WriteHalf<S>>>,
    clock: Option<Arc<PolicyClock>>,
) where
    S: AsyncWrite + Unpin + Send + 'static,
{
    let mut buffer = vec![0u8; MAX_UDP_PAYLOAD];
    loop {
        let Ok((size, destination)) = session.recv_from(&mut buffer).await else {
            return;
        };
        if let Some(clock) = &clock {
            clock.touch();
        }
        let mut writer = write.lock().await;
        if write_udp_frame(&mut *writer, &destination, &buffer[..size])
            .await
            .is_err()
        {
            return;
        }
    }
}

async fn relay_udp<S>(
    stream: S,
    udp_connector: &dyn UdpConnector,
    source: SocketAddr,
    relay_timeout: Duration,
    clock: Option<Arc<PolicyClock>>,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (read, write) = tokio::io::split(stream);
    let write = Arc::new(Mutex::new(write));
    let mut reader = UdpFrameReader::new(read);

    // Mirror Go's routing.UDPDispatcher: the first valid non-empty packet
    // establishes the routed UDP session. A rejected/failed dispatch drops
    // that packet without tearing down the Trojan stream; a later packet may
    // establish a session. Targets sharing a target-aware session reuse it,
    // while fixed-target connectors receive one session per destination.
    let (first_session, first_target) = loop {
        let Some((destination, payload)) = reader.read_packet().await? else {
            return Ok(());
        };
        if destination.network != Network::Udp {
            return Err(TrojanError::NetworkMismatch(destination.network).into());
        }
        if let Some(clock) = &clock {
            clock.touch();
        }
        if payload.is_empty() {
            continue;
        }
        match udp_connector
            .connect_udp_with_payload(source, destination.clone(), &payload)
            .await
        {
            Ok(Some(session)) => {
                let session: Arc<dyn UdpSession> = Arc::from(session);
                if session.send_to(&destination, &payload).await.is_err() {
                    continue;
                }
                break (session, destination);
            }
            Ok(None) | Err(_) => continue,
        }
    };

    let mut sessions: HashMap<Destination, Arc<dyn UdpSession>> = HashMap::new();
    sessions.insert(first_target.clone(), Arc::clone(&first_session));
    let mut responses = JoinSet::new();
    responses.spawn(run_udp_responses(
        Arc::clone(&first_session),
        Arc::clone(&write),
        clock.clone(),
    ));

    let request = async {
        loop {
            tokio::select! {
                Some(_) = responses.join_next(), if !responses.is_empty() => {
                    continue;
                }
                packet = reader.read_packet() => {
                    let Some((destination, payload)) = packet? else {
                        return Ok::<(), ProxyError>(());
                    };
                    if destination.network != Network::Udp {
                        return Err(TrojanError::NetworkMismatch(destination.network).into());
                    }
                    if let Some(clock) = &clock {
                        clock.touch();
                    }
                    if payload.is_empty() {
                        continue;
                    }
                    let shared = sessions
                        .values()
                        .find(|session| session.supports_target_change())
                        .cloned();
                    let session = if let Some(session) = sessions.get(&destination) {
                        Arc::clone(session)
                    } else if let Some(session) = shared {
                        session
                    } else {
                        let Ok(Some(session)) = udp_connector
                            .connect_udp_with_payload(source, destination.clone(), &payload)
                            .await
                        else {
                            continue;
                        };
                        let session: Arc<dyn UdpSession> = Arc::from(session);
                        sessions.insert(destination.clone(), Arc::clone(&session));
                        responses.spawn(run_udp_responses(
                            Arc::clone(&session),
                            Arc::clone(&write),
                            clock.clone(),
                        ));
                        session
                    };
                    session.send_to(&destination, &payload).await?;
                }
            }
        }
    };
    if clock.is_some() {
        request.await
    } else {
        timed(relay_timeout, "relay", request).await
    }
}

enum HeaderOutcome {
    Trojan {
        header: RequestHeader,
        user_index: usize,
        early_data: Vec<u8>,
    },
    Fallback {
        buffered: Vec<u8>,
    },
}

/// Incrementally reads and authenticates one Trojan request header.
///
/// Fragmented reads are accepted up to [`MAX_REQUEST_HEADER_LEN`]. Bytes after
/// the header are returned as early data. Non-hexadecimal hash prefixes, a
/// wrong first separator, and unknown hashes trigger fallback when allowed;
/// malformed commands/addresses and a bad trailing CRLF are hard errors (like
/// Go `ConnReader.ParseHeader`). Missing bytes on EOF return
/// [`TrojanError::Truncated`].
async fn read_request_header<S>(
    stream: &mut S,
    users: &[TrojanUser],
    allow_fallback: bool,
) -> Result<HeaderOutcome, ProxyError>
where
    S: AsyncRead + Unpin,
{
    let mut buffer = Vec::with_capacity(MAX_REQUEST_HEADER_LEN);
    let mut chunk = [0u8; 128];
    let mut eof = false;

    loop {
        // A Trojan password hash is strictly 56 lowercase hex ASCII bytes.
        // Seeing anything else early (for example an HTTP or TLS probe) means
        // the stream cannot be a valid Trojan request, so fallback/reject
        // without waiting for 58 bytes.
        let hash_prefix_len = buffer.len().min(PASSWORD_HASH_LEN);
        if buffer[..hash_prefix_len]
            .iter()
            .any(|byte| !is_lower_hex(*byte))
        {
            return invalid_protocol(buffer, allow_fallback, TrojanError::InvalidHashHex);
        }

        // Go checks first[56] == '\r' before looking up the user. A mismatch
        // is a non-Trojan stream and may use fallback; a valid first byte of
        // CRLF followed by malformed data is handled by the codec below.
        if buffer.len() > PASSWORD_HASH_LEN && buffer.get(PASSWORD_HASH_LEN) != Some(&b'\r') {
            return invalid_protocol(buffer, allow_fallback, TrojanError::InvalidCrlf);
        }

        if buffer.len() >= PASSWORD_HASH_LEN {
            let candidate: [u8; PASSWORD_HASH_LEN] = buffer
                .get(..PASSWORD_HASH_LEN)
                .and_then(|slice| slice.try_into().ok())
                .ok_or(TrojanError::Truncated)?;
            match find_user_index(users, &candidate) {
                Some(user_index) => {
                    if buffer.len() >= PASSWORD_HASH_LEN + 2 {
                        match decode_request_header(&buffer, &users[user_index].hash) {
                            Ok((header, consumed)) => {
                                let early_data =
                                    buffer.get(consumed..).unwrap_or_default().to_vec();
                                return Ok(HeaderOutcome::Trojan {
                                    header,
                                    user_index,
                                    early_data,
                                });
                            }
                            Err(TrojanError::Truncated) => {
                                if eof || buffer.len() >= MAX_REQUEST_HEADER_LEN {
                                    return Err(TrojanError::Truncated.into());
                                }
                            }
                            Err(error) => return Err(error.into()),
                        }
                    }
                }
                None => {
                    if allow_fallback {
                        return Ok(HeaderOutcome::Fallback { buffered: buffer });
                    }
                    return Err(ProxyError::Authentication);
                }
            }
        }

        if eof {
            if allow_fallback && !buffer.is_empty() {
                return Ok(HeaderOutcome::Fallback { buffered: buffer });
            }
            return Err(TrojanError::Truncated.into());
        }

        if buffer.len() >= MAX_REQUEST_HEADER_LEN {
            return Err(TrojanError::Truncated.into());
        }
        let remaining = MAX_REQUEST_HEADER_LEN.saturating_sub(buffer.len());
        let limit = remaining.min(chunk.len());
        let read = stream.read(&mut chunk[..limit]).await?;
        if read == 0 {
            eof = true;
        } else {
            buffer.extend_from_slice(&chunk[..read]);
        }
    }
}

fn invalid_protocol(
    buffered: Vec<u8>,
    allow_fallback: bool,
    error: TrojanError,
) -> Result<HeaderOutcome, ProxyError> {
    if allow_fallback {
        Ok(HeaderOutcome::Fallback { buffered })
    } else {
        Err(error.into())
    }
}

/// Finds the last configured user whose hash matches `candidate`.
///
/// Every configured user is compared with `subtle::ConstantTimeEq`; the index
/// is selected branchlessly with `ConditionallySelectable`, so comparison work
/// does not reveal where (or whether) a match occurred.
fn find_user_index(users: &[TrojanUser], candidate: &[u8; PASSWORD_HASH_LEN]) -> Option<usize> {
    let mut found = Choice::from(0u8);
    let mut matched_index = 0u32;
    for (index, user) in users.iter().enumerate() {
        let matches = candidate[..].ct_eq(&user.hash[..])
            & Choice::from(u8::from(user.lifecycle.accepts_authentication()));
        let index = u32::try_from(index).unwrap_or(u32::MAX);
        matched_index = u32::conditional_select(&matched_index, &index, matches);
        found |= matches;
    }
    if bool::from(found) {
        usize::try_from(matched_index).ok()
    } else {
        None
    }
}

fn is_lower_hex(byte: u8) -> bool {
    matches!(byte, b'0'..=b'9' | b'a'..=b'f')
}
