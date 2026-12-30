//! Pre-authentication reads are replayable. Never send a TLS alert or
//! discard a record header before deciding whether to relay to Dest.

use std::{io, net::SocketAddr};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
};
use xrustcore_utls::{Error as UtlsError, MAX_HELLO_LEN, agent_len};

use crate::{Error, RealityServerConfig, Result, record::HANDSHAKE};

async fn append<S: AsyncRead + Unpin>(io: &mut S, wire: &mut Vec<u8>, n: usize) -> Result<()> {
    let read = io.take(n as u64).read_to_end(wire).await?;
    if read != n {
        if wire.is_empty() {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        return Err(UtlsError::Hello("truncated ClientHello record").into());
    }
    Ok(())
}

/// Read exactly through ClientHello. Even if every fragment carries only
/// one byte, the replay prefix is bounded by 6 * MAX_HELLO_LEN.
pub(crate) async fn receive<S: AsyncRead + Unpin>(
    io: &mut S,
    wire: &mut Vec<u8>,
) -> Result<Vec<u8>> {
    let mut raw = Vec::new();
    loop {
        let start = wire.len();
        append(io, wire, 1).await?;
        if wire[start] != HANDSHAKE {
            return Err(UtlsError::Hello("not a TLS handshake").into());
        }
        append(io, wire, 4).await?;
        let [3, 1..=3, hi, lo] = wire[start + 1..] else {
            return Err(UtlsError::Hello("wrong record version").into());
        };
        let n = usize::from(u16::from_be_bytes([hi, lo]));
        if n == 0 || raw.len() + n > MAX_HELLO_LEN {
            return Err(UtlsError::Hello("invalid ClientHello record size").into());
        }
        append(io, wire, n).await?;
        raw.extend_from_slice(&wire[start + 5..]);
        if raw.first() != Some(&1) {
            return Err(UtlsError::Hello("expected ClientHello").into());
        }
        if raw.len() >= 4 {
            let size = agent_len(&raw)?;
            if size < raw.len() {
                return Err(UtlsError::Hello("data after ClientHello").into());
            }
            if size == raw.len() {
                return Ok(raw);
            }
        }
    }
}

fn proxy_header(version: u64, peer: SocketAddr, local: SocketAddr) -> Result<Vec<u8>> {
    let source = peer.ip().to_canonical();
    let destination = local.ip().to_canonical();
    let (family, size) = match (source, destination) {
        (std::net::IpAddr::V4(_), std::net::IpAddr::V4(_)) => (0x11, 12),
        (std::net::IpAddr::V6(_), std::net::IpAddr::V6(_)) => (0x21, 36),
        _ => return Err(UtlsError::Config("mixed PROXY address families").into()),
    };
    if version == 1 {
        let proto = if source.is_ipv4() { "TCP4" } else { "TCP6" };
        return Ok(format!(
            "PROXY {proto} {source} {destination} {} {}\r\n",
            peer.port(),
            local.port()
        )
        .into_bytes());
    }
    let mut header = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
    header.extend([0x21, family, 0, size]);
    for ip in [source, destination] {
        match ip {
            std::net::IpAddr::V4(addr) => header.extend(addr.octets()),
            std::net::IpAddr::V6(addr) => header.extend(addr.octets()),
        }
    }
    header.extend(peer.port().to_be_bytes());
    header.extend(local.port().to_be_bytes());
    Ok(header)
}

pub(crate) async fn relay<S: AsyncRead + AsyncWrite + Unpin>(
    io: S,
    config: &RealityServerConfig,
    addresses: Option<(SocketAddr, SocketAddr)>,
    prefix: &[u8],
) -> Result<()> {
    let mut dest = TcpStream::connect(&config.dest)
        .await
        .map_err(Error::Dest)?;
    if config.xver != 0 {
        let (peer, local) = addresses.ok_or(UtlsError::Config("missing PROXY addresses"))?;
        dest.write_all(&proxy_header(config.xver, peer, local)?)
            .await
            .map_err(Error::Dest)?;
    }
    // Include replay in the bidirectional pump: a target can start writing
    // before consuming the prefix. Each EOF shuts down only its write half.
    let (reader, writer) = tokio::io::split(io);
    let mut replay = tokio::io::join(prefix.chain(reader), writer);
    tokio::io::copy_bidirectional(&mut replay, &mut dest)
        .await
        .map_err(Error::Dest)?;
    Ok(())
}
