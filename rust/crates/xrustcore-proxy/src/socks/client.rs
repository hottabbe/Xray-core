//! SOCKS4/4a and SOCKS5 client helpers over an already connected stream.

use std::{io, time::Duration};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use xrustcore_net::{Address, AddressError, Destination, Network, Port};

use super::{
    SOCKS5_VERSION, Socks4Command, Socks4Request, Socks5ClientConfig, Socks5ReplyCode,
    SocksAuthMethod, SocksCommand, SocksError, SocksReply, SocksRequest, decode_auth_reply,
    decode_method_selection, decode_reply, decode_socks4_reply, encode_auth, encode_greeting,
    encode_request, encode_socks4_request,
};
use crate::{ProxyError, timed};

const DEFAULT_CLIENT_TIMEOUT: Duration = Duration::from_secs(20);
const SOCKS4_REPLY_LEN: usize = 8;

/// Connects through an already opened SOCKS4/4a stream.
///
/// IPv4 destinations use SOCKS4, domains use the SOCKS4a marker. The request is
/// encoded with [`encode_socks4_request`], written and flushed, then the 8-byte
/// reply is read without over-reading any server-first tunnel data. The same
/// stream is returned on success.
pub async fn connect_socks4<S>(
    stream: S,
    destination: &Destination,
    user_id: &str,
) -> Result<S, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    connect_socks4_with_timeout(stream, destination, user_id, DEFAULT_CLIENT_TIMEOUT).await
}

/// Same as [`connect_socks4`] with explicit request/reply budgets.
pub async fn connect_socks4_with_timeout<S>(
    mut stream: S,
    destination: &Destination,
    user_id: &str,
    timeout: Duration,
) -> Result<S, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request = Socks4Request {
        command: Socks4Command::Connect,
        destination: destination.clone(),
        user_id: user_id.to_owned(),
    };
    let mut wire = Vec::with_capacity(16 + destination.address.to_string().len());
    encode_socks4_request(&request, &mut wire)?;

    timed(timeout, "SOCKS4 request", async {
        stream.write_all(&wire).await?;
        stream.flush().await?;
        Ok(())
    })
    .await?;

    let mut reply = [0u8; SOCKS4_REPLY_LEN];
    timed(timeout, "SOCKS4 reply", async {
        stream.read_exact(&mut reply).await?;
        Ok(())
    })
    .await?;
    let (reply, consumed) = decode_socks4_reply(&reply)?;
    if consumed != SOCKS4_REPLY_LEN {
        return Err(ProxyError::InvalidMessage("trailing SOCKS4 reply bytes"));
    }
    if !reply.code.is_granted() {
        return Err(SocksError::Socks4Rejected(reply.code).into());
    }
    Ok(stream)
}

/// Connects to a domain through SOCKS4a.
///
/// The domain is sent verbatim after the `0.0.0.1` marker following the user id.
pub async fn connect_socks4a<S>(
    stream: S,
    domain: &str,
    port: Port,
    user_id: &str,
) -> Result<S, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    connect_socks4a_with_timeout(stream, domain, port, user_id, DEFAULT_CLIENT_TIMEOUT).await
}

/// Same as [`connect_socks4a`] with explicit request/reply budgets.
pub async fn connect_socks4a_with_timeout<S>(
    stream: S,
    domain: &str,
    port: Port,
    user_id: &str,
    timeout: Duration,
) -> Result<S, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let address = Address::parse_host(domain).map_err(SocksError::from)?;
    let destination = Destination::new(Network::Tcp, address, port).map_err(SocksError::from)?;
    connect_socks4_with_timeout(stream, &destination, user_id, timeout).await
}

const SOCKS5_REPLY_STATUS_LEN: usize = 3;

/// Pre-encoded SOCKS5 greeting, optional RFC 1929 credentials and request.
pub(crate) struct Socks5Handshake {
    greeting: Vec<u8>,
    auth: Vec<u8>,
    request: Vec<u8>,
    uses_auth: bool,
}

/// Validates and encodes all SOCKS5 handshake messages before any network I/O.
///
/// Encoding order matches the historical `connect_socks5` implementation: the
/// request is validated first, then credentials, then the greeting. Callers can
/// pass the result to [`perform_socks5_handshake`] under their own deadline.
pub(crate) fn encode_socks5_handshake(
    config: &Socks5ClientConfig,
    request: &SocksRequest,
) -> Result<Socks5Handshake, ProxyError> {
    let mut request_wire = Vec::with_capacity(32);
    encode_request(request, &mut request_wire)?;

    let mut auth_wire = Vec::new();
    let method = if let Some(auth) = &config.auth {
        encode_auth(auth, &mut auth_wire)?;
        SocksAuthMethod::UsernamePassword
    } else {
        SocksAuthMethod::NoAuth
    };
    let mut greeting_wire = Vec::with_capacity(3);
    encode_greeting(&[method.as_u8()], &mut greeting_wire)?;

    Ok(Socks5Handshake {
        greeting: greeting_wire,
        auth: auth_wire,
        request: request_wire,
        uses_auth: config.auth.is_some(),
    })
}

/// Runs greeting, optional authentication, request and reply parsing.
///
/// The client offers exactly one authentication method, matching Go's
/// `ClientHandshake`: no-auth when [`Socks5ClientConfig::auth`] is `None`, or
/// RFC 1929 username/password otherwise. Reply bytes are read with exact-sized
/// reads, so server-first early data is never consumed. A failing reply code is
/// reported after the first three reply bytes, matching Go.
pub(crate) async fn perform_socks5_handshake<S>(
    stream: &mut S,
    handshake: &Socks5Handshake,
) -> Result<SocksReply, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    write_flush(stream, &handshake.greeting).await?;
    let mut selection = [0u8; 2];
    stream.read_exact(&mut selection).await?;
    let (selected, _) = decode_method_selection(&selection)?;
    let selected = selected.ok_or(SocksError::NoAcceptableAuthMethod)?;
    let expected = if handshake.uses_auth {
        SocksAuthMethod::UsernamePassword
    } else {
        SocksAuthMethod::NoAuth
    };
    if selected != expected {
        return Err(SocksError::UnexpectedAuthMethod(selected.as_u8()).into());
    }

    if handshake.uses_auth {
        write_flush(stream, &handshake.auth).await?;
        let mut auth_reply = [0u8; 2];
        stream.read_exact(&mut auth_reply).await?;
        let (status, _) = decode_auth_reply(&auth_reply)?;
        if !status.is_success() {
            return Err(SocksError::AuthenticationFailed.into());
        }
    }

    write_flush(stream, &handshake.request).await?;

    let mut status = [0u8; SOCKS5_REPLY_STATUS_LEN];
    stream.read_exact(&mut status).await?;
    let [version, reply_byte, reserved] = status;
    if version != SOCKS5_VERSION {
        return Err(SocksError::InvalidVersion(version).into());
    }
    let code = Socks5ReplyCode::try_from(reply_byte)?;
    if reserved != 0x00 {
        return Err(SocksError::InvalidReserved(reserved).into());
    }
    if let Some(error) = reply_error(code) {
        return Err(error.into());
    }

    let atyp = stream.read_u8().await?;
    let mut reply = Vec::with_capacity(4 + 1 + 255 + 2);
    reply.extend_from_slice(&status);
    reply.push(atyp);
    let address_len = match atyp {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let len = stream.read_u8().await?;
            reply.push(len);
            usize::from(len)
        }
        other => return Err(SocksError::Address(AddressError::Type(other)).into()),
    };
    let tail_start = reply.len();
    reply.resize(tail_start + address_len + 2, 0);
    let tail = reply
        .get_mut(tail_start..)
        .ok_or(ProxyError::InvalidMessage("invalid SOCKS5 reply"))?;
    stream.read_exact(tail).await?;
    let (decoded, consumed) = decode_reply(&reply)?;
    if consumed != reply.len() || decoded.code != Socks5ReplyCode::Success {
        return Err(ProxyError::InvalidMessage("invalid SOCKS5 reply"));
    }
    Ok(decoded)
}

/// Connects to `target` through an already opened SOCKS5 proxy stream.
///
/// The client offers exactly one authentication method, matching Go's
/// `ClientHandshake`: no-auth when [`Socks5ClientConfig::auth`] is `None`, or
/// RFC 1929 username/password otherwise. After method selection and optional
/// authentication it sends a CONNECT request and reads the reply.
///
/// The reply is read with exact-sized reads, so bytes the server sends after
/// the reply (server-first early data) are never consumed or lost; they remain
/// readable from the returned stream. Dropping the future cancels the
/// handshake without spawning background work.
///
/// The overall handshake is bounded by [`Socks5ClientConfig::timeout`].
/// SOCKS5 UDP ASSOCIATE is handled by
/// [`super::connect_socks5_udp`].
pub async fn connect_socks5<S>(
    stream: S,
    config: &Socks5ClientConfig,
    target: Destination,
) -> Result<S, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    connect_socks5_with_timeout(stream, config, target, config.timeout).await
}

/// Same as [`connect_socks5`] with an explicit overall handshake timeout.
pub async fn connect_socks5_with_timeout<S>(
    mut stream: S,
    config: &Socks5ClientConfig,
    target: Destination,
    timeout: Duration,
) -> Result<S, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request = SocksRequest {
        command: SocksCommand::Connect,
        destination: target,
    };
    let handshake = encode_socks5_handshake(config, &request)?;
    timed(timeout, "SOCKS5 handshake", async {
        perform_socks5_handshake(&mut stream, &handshake).await
    })
    .await?;
    Ok(stream)
}

async fn write_flush(stream: &mut (impl AsyncWrite + Unpin), wire: &[u8]) -> io::Result<()> {
    stream.write_all(wire).await?;
    stream.flush().await
}

fn reply_error(code: Socks5ReplyCode) -> Option<SocksError> {
    match code {
        Socks5ReplyCode::Success => None,
        Socks5ReplyCode::GeneralFailure => Some(SocksError::GeneralFailure),
        Socks5ReplyCode::ConnectionNotAllowed => Some(SocksError::ConnectionNotAllowed),
        Socks5ReplyCode::NetworkUnreachable => Some(SocksError::NetworkUnreachable),
        Socks5ReplyCode::HostUnreachable => Some(SocksError::HostUnreachable),
        Socks5ReplyCode::ConnectionRefused => Some(SocksError::ConnectionRefused),
        Socks5ReplyCode::TtlExpired => Some(SocksError::TtlExpired),
        Socks5ReplyCode::CommandNotSupported => Some(SocksError::CommandNotSupported),
        Socks5ReplyCode::AddressTypeNotSupported => Some(SocksError::AddressTypeNotSupported),
    }
}
