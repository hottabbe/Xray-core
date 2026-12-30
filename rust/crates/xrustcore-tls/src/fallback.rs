//! Pre-authentication reads are replayable. Never send a TLS alert or
//! discard a record header before deciding whether to relay to Dest.

use std::{io, net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::{Instant, sleep_until},
};
use xrustcore_utls::{Error as UtlsError, MAX_HELLO_LEN, agent_len, reality::LimitFallback};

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

/// The target connection, original client and exact replay prefix. Dropping
/// this value (or its relay future) closes both sockets.
pub struct Fallback<S> {
    io: S,
    dest: TcpStream,
    prefix: Vec<u8>,
    upload: Option<Box<Bucket>>,
    download: Option<Box<Bucket>>,
}

pub(crate) async fn connect<S>(
    io: S,
    config: &RealityServerConfig,
    addresses: Option<(SocketAddr, SocketAddr)>,
    prefix: Vec<u8>,
) -> Result<Fallback<S>> {
    let mut dest = TcpStream::connect(&config.dest)
        .await
        .map_err(Error::Dest)?;
    if config.xver != 0 {
        let (peer, local) = addresses.ok_or(UtlsError::Config("missing PROXY addresses"))?;
        dest.write_all(&proxy_header(config.xver, peer, local)?)
            .await
            .map_err(Error::Dest)?;
    }
    Ok(Fallback {
        io,
        dest,
        prefix,
        upload: Bucket::new(&config.limit_fallback_upload),
        download: Bucket::new(&config.limit_fallback_download),
    })
}

impl<S: AsyncRead + AsyncWrite + Unpin> Fallback<S> {
    /// Include replay in the bidirectional pump: a target can start writing
    /// before consuming the prefix. Each EOF shuts down only its write half.
    pub async fn relay(mut self) -> Result<()> {
        let (reader, writer) = tokio::io::split(self.io);
        let (down, mut up) = self.dest.split();
        let upload = async {
            // Go has already mirrored this prefix before wrapping the
            // remaining reader in NewRatelimitedConn.
            up.write_all(&self.prefix).await?;
            drop(self.prefix);
            pump(reader, up, self.upload).await
        };
        tokio::try_join!(upload, pump(down, writer, self.download)).map_err(Error::Dest)?;
        Ok(())
    }
}

async fn pump(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    limit: Option<Box<Bucket>>,
) -> io::Result<()> {
    if let Some(mut bucket) = limit {
        let mut buffer = vec![0; 8192];
        loop {
            let n = reader.read(&mut buffer).await?;
            if n == 0 {
                break;
            }
            bucket.wait(n).await;
            writer.write_all(&buffer[..n]).await?;
            writer.flush().await?;
        }
    } else {
        tokio::io::copy(&mut reader, &mut writer).await?;
    }
    writer.shutdown().await
}

// Per direction and per connection. Store byte credits scaled by 10^9 so
// even small reads and subsecond intervals retain fractional tokens.
const SCALE: u128 = 1_000_000_000;

struct Bucket {
    after: u64,
    rate: u128,
    capacity: u128,
    credit: u128,
    last: Instant,
}

impl Bucket {
    fn new(limit: &LimitFallback) -> Option<Box<Self>> {
        let rate = limit.bytes_per_sec;
        if rate == 0 {
            return None;
        }
        let capacity = u128::from(limit.burst_bytes_per_sec.max(rate)) * SCALE;
        Some(Box::new(Self {
            after: limit.after_bytes,
            rate: rate.into(),
            capacity,
            credit: capacity,
            last: Instant::now(),
        }))
    }

    async fn wait(&mut self, n: usize) {
        if self.after > 0 {
            // Like RatelimitedConn.Read, exempt the entire crossing read.
            self.after = self.after.saturating_sub(n as u64);
            return;
        }
        let now = Instant::now();
        let refill = (now - self.last).as_nanos().saturating_mul(self.rate);
        self.last = now;
        let available = self.credit.saturating_add(refill).min(self.capacity);
        let cost = n as u128 * SCALE;
        self.credit = available.saturating_sub(cost);
        if cost > available {
            // A read is at most 8192 bytes and the rate at least 1 byte/s.
            let nanos = (cost - available).div_ceil(self.rate);
            self.last += Duration::from_nanos(nanos as u64);
            sleep_until(self.last).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn fallback_budget_allows_initial_reads_burst_and_refill() {
        assert!(Bucket::new(&LimitFallback::default()).is_none());
        let mut bucket = Bucket::new(&LimitFallback {
            after_bytes: 3,
            bytes_per_sec: 10,
            burst_bytes_per_sec: 20,
        })
        .unwrap();
        let start = Instant::now();
        bucket.wait(4).await;
        bucket.wait(20).await;
        assert_eq!(start.elapsed(), Duration::ZERO);
        bucket.wait(5).await;
        assert_eq!(start.elapsed(), Duration::from_millis(500));
        tokio::time::advance(Duration::from_secs(3)).await;
        bucket.wait(30).await;
        assert_eq!(start.elapsed(), Duration::from_millis(4500));
    }
}
