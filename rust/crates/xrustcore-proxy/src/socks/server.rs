//! Asynchronous SOCKS4/4a/5 CONNECT and SOCKS5 UDP ASSOCIATE server.

use std::{
    collections::HashMap,
    future::Future,
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::{Instant, timeout_at},
};
use xrustcore_net::{Address, AddressError, Port, SocketError};
use xrustcore_transport::StreamAddr;

use super::{
    AUTH_METHOD_NO_ACCEPTABLE, AUTH_VERSION, MAX_CREDENTIAL_LEN, MAX_DOMAIN_LEN,
    MAX_SOCKS4_USER_ID_LEN, SOCKS4_VERSION, SOCKS5_VERSION, Socks4Command, Socks4Reply,
    Socks4ReplyCode, Socks4Request, Socks5ReplyCode, SocksAuthMethod, SocksAuthStatus,
    SocksCommand, SocksError, SocksReply, SocksRequest, decode_auth, decode_request,
    decode_socks4_request, encode_reply, encode_socks4_reply,
};
use crate::{
    BoxStream, Connector, DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_RELAY_TIMEOUT, ProxyError,
    http::constant_time_eq,
    relay::{self, PlainIo, RelayPrefixed, RelayStream},
    timed,
    udp::UdpConnector,
};

mod udp;

/// Required client authentication method.
#[derive(Clone, Default)]
pub enum SocksAuth {
    #[default]
    None,
    UsernamePassword(HashMap<String, String>),
}

#[derive(Clone)]
pub struct SocksServerConfig {
    pub auth: SocksAuth,
    pub user_level: u32,
    /// Budget for negotiation and request parsing. Dial and final reply each get
    /// a separate budget of the same duration.
    pub handshake_timeout: Duration,
    /// Maximum total time for a connected tunnel (including after a half-close).
    pub relay_timeout: Duration,
}

impl Default for SocksServerConfig {
    fn default() -> Self {
        Self {
            auth: SocksAuth::None,
            user_level: 0,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            relay_timeout: DEFAULT_RELAY_TIMEOUT,
        }
    }
}

/// Handles one SOCKS5 CONNECT client. Drop the future to close its streams.
pub async fn handle_socks5<S, C>(
    stream: S,
    connector: Arc<C>,
    config: &SocksServerConfig,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    C: Connector + ?Sized,
{
    handle(PlainIo(stream), connector, config, None).await
}

/// UDP ASSOCIATE options. By default the relay binds the control connection's
/// local address, on an ephemeral port.
#[derive(Clone, Copy)]
pub struct SocksUdpConfig {
    /// UDP relay bind address. Its port is ignored.
    pub local: SocketAddr,
    /// TCP peer, used to identify the client if the request supplies no IP.
    pub peer: SocketAddr,
    /// Time without accepted request packets or delivered replies.
    pub idle_timeout: Duration,
}

/// Handles CONNECT or UDP ASSOCIATE. The caller supplies actual control
/// connection endpoints; UDP sockets and flows are owned by the handler.
pub async fn handle_socks5_with_udp<S, C>(
    stream: S,
    connector: Arc<C>,
    config: &SocksServerConfig,
    udp_connector: Arc<dyn UdpConnector>,
    udp_config: SocksUdpConfig,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    C: Connector + ?Sized,
{
    let deadline = Instant::now() + config.handshake_timeout;
    handle_with_deadline(
        PlainIo(stream),
        connector,
        config,
        Some((udp_connector, udp_config)),
        deadline,
    )
    .await
}

/// Handles one SOCKS4/4a CONNECT client. Drop the future to close its streams.
///
/// SOCKS4 BIND and unknown commands receive a rejected reply (`0x5B`) and an
/// error. When username/password authentication is configured, SOCKS4 is
/// rejected with `0x5B` like Go's server; with no authentication any user id is
/// accepted and ignored.
pub async fn handle_socks4<S, C>(
    stream: S,
    connector: Arc<C>,
    config: &SocksServerConfig,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    C: Connector + ?Sized,
{
    let deadline = Instant::now() + config.handshake_timeout;
    handle_socks4_with_deadline(PlainIo(stream), connector, config, deadline).await
}

/// Auto-detects SOCKS4/4a or SOCKS5 from the first byte and handles CONNECT.
///
/// Other version bytes fail with [`SocksError::InvalidVersion`] without a
/// reply, matching the version dispatch in Go's `ServerSession.Handshake`.
pub async fn handle_socks_auto<S, C>(
    stream: S,
    connector: Arc<C>,
    config: &SocksServerConfig,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    C: Connector + ?Sized,
{
    handle_socks_auto_impl(PlainIo(stream), connector, config).await
}

/// Auto-detects SOCKS4/4a or SOCKS5 from a runtime stream, preserving
/// write-side splice support for RAW TCP relays.
pub async fn handle_socks_auto_stream<C>(
    stream: BoxStream,
    connector: Arc<C>,
    config: &SocksServerConfig,
) -> Result<(), ProxyError>
where
    C: Connector + ?Sized,
{
    handle_socks_auto_impl(stream, connector, config).await
}

async fn handle_socks_auto_impl<S, C>(
    mut stream: S,
    connector: Arc<C>,
    config: &SocksServerConfig,
) -> Result<(), ProxyError>
where
    S: RelayStream,
    C: Connector + ?Sized,
{
    let deadline = Instant::now() + config.handshake_timeout;
    let version = read_version(&mut stream, deadline).await?;
    let stream = RelayPrefixed::new(vec![version], stream);
    match version {
        SOCKS4_VERSION => handle_socks4_with_deadline(stream, connector, config, deadline).await,
        SOCKS5_VERSION => handle_with_deadline(stream, connector, config, None, deadline).await,
        other => Err(SocksError::InvalidVersion(other).into()),
    }
}

/// Alias for [`handle_socks_auto`] for future runtime integration.
pub async fn handle_socks<S, C>(
    stream: S,
    connector: Arc<C>,
    config: &SocksServerConfig,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    C: Connector + ?Sized,
{
    handle_socks_auto(stream, connector, config).await
}

/// Auto-detects SOCKS4/4a or SOCKS5 and supports SOCKS5 UDP ASSOCIATE.
pub async fn handle_socks_auto_with_udp<S, C>(
    stream: S,
    connector: Arc<C>,
    config: &SocksServerConfig,
    udp_connector: Arc<dyn UdpConnector>,
    udp_config: SocksUdpConfig,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    C: Connector + ?Sized,
{
    let mut stream = PlainIo(stream);
    let deadline = Instant::now() + config.handshake_timeout;
    let version = read_version(&mut stream, deadline).await?;
    let stream = RelayPrefixed::new(vec![version], stream);
    match version {
        SOCKS4_VERSION => handle_socks4_with_deadline(stream, connector, config, deadline).await,
        SOCKS5_VERSION => {
            handle_with_deadline(
                stream,
                connector,
                config,
                Some((udp_connector, udp_config)),
                deadline,
            )
            .await
        }
        other => Err(SocksError::InvalidVersion(other).into()),
    }
}

/// Alias for [`handle_socks_auto_with_udp`].
pub async fn handle_socks_with_udp<S, C>(
    stream: S,
    connector: Arc<C>,
    config: &SocksServerConfig,
    udp_connector: Arc<dyn UdpConnector>,
    udp_config: SocksUdpConfig,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    C: Connector + ?Sized,
{
    handle_socks_auto_with_udp(stream, connector, config, udp_connector, udp_config).await
}

async fn read_version(
    stream: &mut (impl AsyncRead + Unpin),
    deadline: Instant,
) -> Result<u8, ProxyError> {
    timeout_at(deadline, stream.read_u8())
        .await
        .map_err(|_| ProxyError::Timeout("SOCKS handshake"))?
        .map_err(ProxyError::from)
}

async fn timed_until<T>(
    deadline: Instant,
    phase: &'static str,
    operation: impl Future<Output = Result<T, ProxyError>>,
) -> Result<T, ProxyError> {
    timeout_at(deadline, operation)
        .await
        .map_err(|_| ProxyError::Timeout(phase))?
}

async fn handle<S, C>(
    stream: S,
    connector: Arc<C>,
    config: &SocksServerConfig,
    udp: Option<(Arc<dyn UdpConnector>, SocksUdpConfig)>,
) -> Result<(), ProxyError>
where
    S: RelayStream,
    C: Connector + ?Sized,
{
    let deadline = Instant::now() + config.handshake_timeout;
    handle_with_deadline(stream, connector, config, udp, deadline).await
}

async fn handle_with_deadline<S, C>(
    mut stream: S,
    connector: Arc<C>,
    config: &SocksServerConfig,
    udp: Option<(Arc<dyn UdpConnector>, SocksUdpConfig)>,
    handshake_deadline: Instant,
) -> Result<(), ProxyError>
where
    S: RelayStream,
    C: Connector + ?Sized,
{
    let (request, username) = timed_until(handshake_deadline, "SOCKS handshake", async {
        let username = authenticate(&mut stream, &config.auth).await?;
        match read_request(&mut stream, udp.is_some()).await {
            Ok(request) => Ok((request, username)),
            Err(error) => {
                let code = match &error {
                    ProxyError::Socks(SocksError::UnknownCommand(_)) => {
                        Socks5ReplyCode::CommandNotSupported
                    }
                    ProxyError::Socks(SocksError::Address(AddressError::Type(_))) => {
                        Socks5ReplyCode::AddressTypeNotSupported
                    }
                    _ => Socks5ReplyCode::GeneralFailure,
                };
                send_reply(&mut stream, code, None).await?;
                Err(error)
            }
        }
    })
    .await?;
    connector.authenticated(username.as_deref(), config.user_level, None);

    if let Some((connector, options)) = udp
        && request.command == SocksCommand::UdpAssociate
    {
        return udp::associate(
            &mut stream,
            connector,
            options,
            config.handshake_timeout,
            request.destination,
        )
        .await;
    }

    let (mut uplink, mut downlink) = tokio::io::split(stream);
    let mut early_reply = false;
    let reply = Box::pin(async {
        early_reply = true;
        send_reply(&mut downlink, Socks5ReplyCode::Success, None).await
    });
    let mut prefix = Vec::new();
    let dial = timed(
        config.handshake_timeout,
        "dial",
        connector.connect_tunnel(request.destination, &mut uplink, &mut prefix, reply),
    )
    .await;
    let mut stream = uplink.unsplit(downlink);
    if !early_reply {
        let (code, bound) = match &dial {
            Ok(target) => (Socks5ReplyCode::Success, target.local_addr().ok().flatten()),
            Err(error) => (dial_reply(error), None),
        };
        timed(
            config.handshake_timeout,
            "SOCKS reply",
            send_reply(&mut stream, code, bound),
        )
        .await?;
    }

    let mut target = dial?;
    let mut stream = RelayPrefixed::new(prefix, stream);
    timed(config.relay_timeout, "relay", async {
        relay::copy_bidirectional(&mut stream, &mut target).await?;
        Ok(())
    })
    .await
}

async fn handle_socks4_with_deadline<S, C>(
    mut stream: S,
    connector: Arc<C>,
    config: &SocksServerConfig,
    handshake_deadline: Instant,
) -> Result<(), ProxyError>
where
    S: RelayStream,
    C: Connector + ?Sized,
{
    let request = timed_until(handshake_deadline, "SOCKS handshake", async {
        let mut header = [0u8; 2];
        stream.read_exact(&mut header).await?;
        let [version, command] = header;
        if version != SOCKS4_VERSION {
            return Err(SocksError::InvalidVersion(version).into());
        }
        if matches!(config.auth, SocksAuth::UsernamePassword(_)) {
            send_socks4_reply(&mut stream, Socks4ReplyCode::Rejected).await?;
            return Err(ProxyError::Authentication);
        }
        match read_socks4_request(&mut stream, version, command).await {
            Ok(request) if request.command == Socks4Command::Connect => Ok(request),
            Ok(request) => {
                send_socks4_reply(&mut stream, Socks4ReplyCode::Rejected).await?;
                Err(SocksError::UnknownCommand(request.command.as_u8()).into())
            }
            Err(error) => {
                if matches!(error, ProxyError::Socks(SocksError::UnknownCommand(_))) {
                    send_socks4_reply(&mut stream, Socks4ReplyCode::Rejected).await?;
                }
                Err(error)
            }
        }
    })
    .await?;

    connector.authenticated(None, config.user_level, None);
    let (mut uplink, mut downlink) = tokio::io::split(stream);
    let mut early_reply = false;
    let reply = Box::pin(async {
        early_reply = true;
        send_socks4_reply(&mut downlink, Socks4ReplyCode::Granted).await
    });
    let mut prefix = Vec::new();
    let dial = timed(
        config.handshake_timeout,
        "dial",
        connector.connect_tunnel(request.destination, &mut uplink, &mut prefix, reply),
    )
    .await;
    let mut stream = uplink.unsplit(downlink);
    if !early_reply {
        let code = if dial.is_ok() {
            Socks4ReplyCode::Granted
        } else {
            Socks4ReplyCode::Rejected
        };
        timed(
            config.handshake_timeout,
            "SOCKS reply",
            send_socks4_reply(&mut stream, code),
        )
        .await?;
    }
    let mut target = dial?;
    let mut stream = RelayPrefixed::new(prefix, stream);
    timed(config.relay_timeout, "relay", async {
        relay::copy_bidirectional(&mut stream, &mut target).await?;
        Ok(())
    })
    .await
}

async fn read_socks4_request(
    stream: &mut (impl AsyncRead + Unpin),
    version: u8,
    command: u8,
) -> Result<Socks4Request, ProxyError> {
    let mut raw = Vec::with_capacity(32);
    raw.push(version);
    raw.push(command);
    let mut fixed = [0u8; 6];
    stream.read_exact(&mut fixed).await?;
    raw.extend_from_slice(&fixed);
    let ip_first = fixed[2];

    let mut user_id_len = 0usize;
    loop {
        let byte = stream.read_u8().await?;
        raw.push(byte);
        if byte == 0 {
            break;
        }
        user_id_len = user_id_len
            .checked_add(1)
            .ok_or(SocksError::UserIdTooLong(usize::MAX))?;
        if user_id_len > MAX_SOCKS4_USER_ID_LEN {
            return Err(SocksError::UserIdTooLong(user_id_len).into());
        }
    }

    if ip_first == 0 {
        let mut domain_len = 0usize;
        loop {
            let byte = stream.read_u8().await?;
            raw.push(byte);
            if byte == 0 {
                break;
            }
            domain_len = domain_len
                .checked_add(1)
                .ok_or(SocksError::Address(AddressError::DomainLength))?;
            if domain_len > MAX_DOMAIN_LEN {
                return Err(SocksError::Address(AddressError::DomainLength).into());
            }
        }
    }

    let (request, consumed) = decode_socks4_request(&raw)?;
    if consumed != raw.len() {
        return Err(ProxyError::InvalidMessage("invalid SOCKS4 request"));
    }
    Ok(request)
}

async fn send_socks4_reply(
    stream: &mut (impl AsyncWrite + Unpin),
    code: Socks4ReplyCode,
) -> Result<(), ProxyError> {
    let reply = Socks4Reply {
        code,
        address: Ipv4Addr::UNSPECIFIED,
        port: Port::new(0),
    };
    let mut wire = Vec::with_capacity(8);
    encode_socks4_reply(&reply, &mut wire)?;
    write_message(stream, &wire).await?;
    Ok(())
}

async fn authenticate(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    auth: &SocksAuth,
) -> Result<Option<String>, ProxyError> {
    let mut greeting = [0; 2];
    stream.read_exact(&mut greeting).await?;
    let [version, count] = greeting;
    if version != SOCKS5_VERSION {
        return Err(SocksError::InvalidVersion(version).into());
    }
    let mut methods = [0; u8::MAX as usize];
    let methods = &mut methods[..usize::from(count)];
    stream.read_exact(methods).await?;
    let expected = match auth {
        SocksAuth::None => SocksAuthMethod::NoAuth,
        SocksAuth::UsernamePassword(_) => SocksAuthMethod::UsernamePassword,
    }
    .as_u8();
    let accepted = methods.contains(&expected);
    let selection = if accepted {
        expected
    } else {
        AUTH_METHOD_NO_ACCEPTABLE
    };
    write_message(stream, &[SOCKS5_VERSION, selection]).await?;
    if !accepted {
        return Err(ProxyError::Authentication);
    }

    if let SocksAuth::UsernamePassword(accounts) = auth {
        let credentials = read_credentials(stream).await?.filter(|credentials| {
            accounts.get(&credentials.username).is_some_and(|password| {
                constant_time_eq(credentials.password.as_bytes(), password.as_bytes())
            })
        });
        let status = if credentials.is_some() {
            SocksAuthStatus::Success
        } else {
            SocksAuthStatus::Failure
        };
        write_message(stream, &[AUTH_VERSION, status.as_u8()]).await?;
        return credentials
            .map(|credentials| Some(credentials.username))
            .ok_or(ProxyError::Authentication);
    }
    Ok(None)
}

async fn read_credentials(
    stream: &mut (impl AsyncRead + Unpin),
) -> io::Result<Option<super::SocksAuth>> {
    let mut frame = [0; 3 + 2 * MAX_CREDENTIAL_LEN];
    stream.read_exact(&mut frame[..2]).await?;
    if frame[0] != AUTH_VERSION || frame[1] == 0 {
        return Ok(None);
    }
    let password_start = 3 + usize::from(frame[1]);
    stream.read_exact(&mut frame[2..password_start]).await?;
    let password_len = usize::from(frame[password_start - 1]);
    if password_len == 0 {
        return Ok(None);
    }
    let end = password_start + password_len;
    stream.read_exact(&mut frame[password_start..end]).await?;
    Ok(decode_auth(&frame[..end]).ok().map(|(auth, _)| auth))
}

async fn read_request(
    stream: &mut (impl AsyncRead + Unpin),
    udp_enabled: bool,
) -> Result<SocksRequest, ProxyError> {
    let mut frame = [0; 7 + MAX_DOMAIN_LEN];
    stream.read_exact(&mut frame[..3]).await?;
    let [version, command, reserved] = [frame[0], frame[1], frame[2]];
    if version != SOCKS5_VERSION {
        return Err(SocksError::InvalidVersion(version).into());
    }
    if !(command == SocksCommand::Connect.as_u8()
        || udp_enabled && command == SocksCommand::UdpAssociate.as_u8())
    {
        return Err(SocksError::UnknownCommand(command).into());
    }
    if reserved != 0 {
        return Err(SocksError::InvalidReserved(reserved).into());
    }
    frame[3] = stream.read_u8().await?;
    let (start, address_len) = match frame[3] {
        0x01 => (4, 4),
        0x04 => (4, 16),
        0x03 => {
            frame[4] = stream.read_u8().await?;
            (5, usize::from(frame[4]))
        }
        tag => return Err(SocksError::Address(AddressError::Type(tag)).into()),
    };
    let end = start + address_len + 2;
    stream.read_exact(&mut frame[start..end]).await?;
    let (request, _) = decode_request(&frame[..end])?;
    Ok(request)
}

async fn send_reply(
    stream: &mut (impl AsyncWrite + Unpin),
    code: Socks5ReplyCode,
    bound: Option<StreamAddr>,
) -> Result<(), ProxyError> {
    let (address, port) = match bound {
        Some(StreamAddr::Ip(addr)) => (Address::from(addr.ip()), Port::new(addr.port())),
        _ => (Address::Ipv4(Ipv4Addr::UNSPECIFIED), Port::default()),
    };
    let mut wire = Vec::new();
    encode_reply(
        &SocksReply {
            code,
            address,
            port,
        },
        &mut wire,
    )?;
    write_message(stream, &wire).await?;
    Ok(())
}

async fn write_message(stream: &mut (impl AsyncWrite + Unpin), wire: &[u8]) -> io::Result<()> {
    stream.write_all(wire).await?;
    stream.flush().await
}

fn dial_reply(error: &ProxyError) -> Socks5ReplyCode {
    use Socks5ReplyCode as Reply;
    match error {
        ProxyError::Socket(SocketError::Resolve { .. } | SocketError::NoAddresses(_)) => {
            Reply::HostUnreachable
        }
        ProxyError::Socket(SocketError::AttemptsFailed { attempts, .. }) => attempts
            .0
            .iter()
            .map(|attempt| io_reply(attempt.source.kind()))
            .find(|&code| code != Reply::GeneralFailure)
            .unwrap_or(Reply::GeneralFailure),
        ProxyError::Io(error) => io_reply(error.kind()),
        _ => Reply::GeneralFailure,
    }
}

fn io_reply(kind: io::ErrorKind) -> Socks5ReplyCode {
    match kind {
        io::ErrorKind::ConnectionRefused => Socks5ReplyCode::ConnectionRefused,
        io::ErrorKind::HostUnreachable => Socks5ReplyCode::HostUnreachable,
        io::ErrorKind::NetworkUnreachable => Socks5ReplyCode::NetworkUnreachable,
        _ => Socks5ReplyCode::GeneralFailure,
    }
}
