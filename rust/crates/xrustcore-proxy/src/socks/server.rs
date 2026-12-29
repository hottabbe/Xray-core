//! Asynchronous SOCKS5 CONNECT and UDP ASSOCIATE server.

use std::{
    collections::HashMap,
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional};
use xrustcore_net::{Address, AddressError, Port, SocketError};
use xrustcore_transport::{PrefixedStream, StreamAddr};

use super::{
    AUTH_METHOD_NO_ACCEPTABLE, AUTH_VERSION, MAX_CREDENTIAL_LEN, MAX_DOMAIN_LEN, SOCKS5_VERSION,
    Socks5ReplyCode, SocksAuthMethod, SocksAuthStatus, SocksCommand, SocksError, SocksReply,
    SocksRequest, decode_auth, decode_request, encode_reply,
};
use crate::{
    Connector, DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_RELAY_TIMEOUT, ProxyError,
    http::constant_time_eq, timed, udp::UdpConnector,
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
    handle(stream, connector, config, None).await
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
    handle(stream, connector, config, Some((udp_connector, udp_config))).await
}

async fn handle<S, C>(
    mut stream: S,
    connector: Arc<C>,
    config: &SocksServerConfig,
    udp: Option<(Arc<dyn UdpConnector>, SocksUdpConfig)>,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    C: Connector + ?Sized,
{
    let request = timed(config.handshake_timeout, "SOCKS handshake", async {
        authenticate(&mut stream, &config.auth).await?;
        match read_request(&mut stream, udp.is_some()).await {
            Ok(request) => Ok(request),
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

    let early_reply = connector.inspects_payload();
    if early_reply {
        timed(
            config.handshake_timeout,
            "SOCKS reply",
            send_reply(&mut stream, Socks5ReplyCode::Success, None),
        )
        .await?;
    }
    let mut prefix = Vec::new();
    let dial = timed(
        config.handshake_timeout,
        "dial",
        connector.connect_with_payload(request.destination, &mut stream, &mut prefix),
    )
    .await;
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
    let mut stream = PrefixedStream::new(prefix, stream);
    timed(config.relay_timeout, "relay", async {
        copy_bidirectional(&mut stream, &mut target).await?;
        Ok(())
    })
    .await
}

async fn authenticate(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    auth: &SocksAuth,
) -> Result<(), ProxyError> {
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
        let accepted = read_credentials(stream).await?.is_some_and(|credentials| {
            accounts.get(&credentials.username).is_some_and(|password| {
                constant_time_eq(credentials.password.as_bytes(), password.as_bytes())
            })
        });
        let status = if accepted {
            SocksAuthStatus::Success
        } else {
            SocksAuthStatus::Failure
        };
        write_message(stream, &[AUTH_VERSION, status.as_u8()]).await?;
        if !accepted {
            return Err(ProxyError::Authentication);
        }
    }
    Ok(())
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
