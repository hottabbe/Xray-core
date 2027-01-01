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

pub(crate) fn proxy_header(version: u64, peer: SocketAddr, local: SocketAddr) -> Result<Vec<u8>> {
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
    prefix: Prefix,
    upload: Option<Box<Bucket>>,
    download: Option<Box<Bucket>>,
}

pub(crate) enum Prefix {
    Client(Vec<u8>),
    Target(Vec<u8>),
}

pub(crate) async fn connect<S>(
    io: S,
    config: &RealityServerConfig,
    addresses: Option<(SocketAddr, SocketAddr)>,
    prefix: Vec<u8>,
) -> Result<Fallback<S>> {
    let dest = dial(config, addresses).await?;
    Ok(connected(io, config, dest, Prefix::Client(prefix)))
}

pub(crate) fn connected<S>(
    io: S,
    config: &RealityServerConfig,
    dest: TcpStream,
    prefix: Prefix,
) -> Fallback<S> {
    Fallback {
        io,
        dest,
        prefix,
        upload: Bucket::new(&config.limit_fallback_upload),
        download: Bucket::new(&config.limit_fallback_download),
    }
}

/// Both the authenticated mirror and the transparent relay use the original
/// client addresses. Only the latter ever gets ownership of the client I/O.
pub(crate) async fn dial(
    config: &RealityServerConfig,
    addresses: Option<(SocketAddr, SocketAddr)>,
) -> Result<TcpStream> {
    let mut dest = TcpStream::connect(&config.dest)
        .await
        .map_err(Error::Dest)?;
    if config.xver != 0 {
        let (peer, local) = addresses.ok_or(UtlsError::Config("missing PROXY addresses"))?;
        dest.write_all(&proxy_header(config.xver, peer, local)?)
            .await
            .map_err(Error::Dest)?;
    }
    Ok(dest)
}

impl<S: AsyncRead + AsyncWrite + Unpin> Fallback<S> {
    /// Include replay in the bidirectional pump: a target can start writing
    /// before consuming the prefix. Each EOF shuts down only its write half.
    pub async fn relay(mut self) -> Result<()> {
        let (reader, writer) = tokio::io::split(self.io);
        let (down, mut up) = self.dest.split();
        let (client, target) = match self.prefix {
            Prefix::Client(bytes) => (bytes, None),
            Prefix::Target(bytes) => (Vec::new(), Some(bytes)),
        };
        let upload = async {
            // Go has already mirrored this prefix before wrapping the
            // remaining reader in NewRatelimitedConn.
            up.write_all(&client).await?;
            drop(client);
            pump(reader, up, self.upload).await
        };
        tokio::try_join!(upload, download(down, writer, self.download, target))
            .map_err(Error::Dest)?;
        Ok(())
    }
}

async fn download(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    mut limit: Option<Box<Bucket>>,
    target: Option<Vec<u8>>,
) -> io::Result<()> {
    if let Some(saved) = target {
        writer.write_all(&saved).await?;
        writer.flush().await?;
    } else if limit.is_some() {
        // xtls/reality writes s2cSaved before creating its download bucket.
        // After failed admission this is one Target read of at most 17 KiB.
        let mut saved = vec![0; 17 * 1024];
        let n = reader.read(&mut saved).await?;
        if n == 0 {
            return writer.shutdown().await;
        }
        writer.write_all(&saved[..n]).await?;
        writer.flush().await?;
    }
    if let Some(bucket) = &mut limit {
        bucket.start = Instant::now();
    }
    pump(reader, writer, limit).await
}

async fn pump(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    limit: Option<Box<Bucket>>,
) -> io::Result<()> {
    if let Some(mut bucket) = limit {
        // io.Copy's generic buffer when the reader is RatelimitedConn.
        let mut buffer = vec![0; 32 * 1024];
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

// juju/ratelimit.NewBucketWithRate refills in discrete quanta anchored
// at creation. Debt can exceed capacity when a single read is very large.
struct Bucket {
    after: u64,
    quantum: u128,
    interval_ns: u128,
    capacity: u128,
    used: u128,
    start: Instant,
    tick: u128,
}

impl Bucket {
    fn new(limit: &LimitFallback) -> Option<Box<Self>> {
        let rate = limit.bytes_per_sec;
        if rate == 0 {
            return None;
        }
        let capacity = u128::from(limit.burst_bytes_per_sec.max(rate));
        // First quantum whose integer fill interval is within 1% of rate.
        let mut quantum = 1u128;
        let interval_ns = loop {
            let scaled = quantum * 1_000_000_000;
            let ns = scaled / u128::from(rate);
            let actual = ns * u128::from(rate);
            if (scaled - actual) * 100 <= actual {
                break ns;
            }
            quantum = (quantum * 11 / 10).max(quantum + 1);
        };
        Some(Box::new(Self {
            after: if limit.after_bytes > i64::MAX as u64 {
                0
            } else {
                limit.after_bytes
            },
            quantum,
            interval_ns,
            capacity,
            used: 0,
            start: Instant::now(),
            tick: 0,
        }))
    }

    async fn wait(&mut self, n: usize) {
        if self.after > 0 {
            // Like RatelimitedConn.Read, exempt the entire crossing read.
            self.after = self.after.saturating_sub(n as u64);
            return;
        }
        let now = Instant::now();
        let elapsed = (now - self.start).as_nanos();
        let tick = elapsed / self.interval_ns;
        let refill = (tick - self.tick).saturating_mul(self.quantum);
        self.tick = tick;
        self.used = self.used.saturating_sub(refill) + n as u128;
        if self.used > self.capacity {
            let ticks = (self.used - self.capacity).div_ceil(self.quantum);
            // At most a 32 KiB read at 1 byte/s; retain partial tick time.
            let nanos = ticks * self.interval_ns - elapsed % self.interval_ns;
            sleep_until(now + Duration::from_nanos(nanos as u64)).await;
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

    #[tokio::test(start_paused = true)]
    async fn crossing_read_and_initial_target_read_are_independent() {
        let limits = LimitFallback {
            after_bytes: 1,
            bytes_per_sec: 4,
            burst_bytes_per_sec: 1,
        };
        let input = vec![1; 17 * 1024 + 32 * 1024 + 7];
        let start = Instant::now();
        let mut output = vec![];
        download(input.as_slice(), &mut output, Bucket::new(&limits), None)
            .await
            .unwrap();
        assert_eq!(output, input);
        // Target first read free; entire next read crosses After; 7 - 4 = 3.
        assert_eq!(start.elapsed(), Duration::from_millis(750));

        let mut bucket = Bucket::new(&limits).unwrap();
        tokio::time::advance(Duration::from_millis(200)).await;
        bucket.wait(9).await;
        bucket.wait(4).await;
        bucket.wait(1).await;
        assert_eq!(start.elapsed(), Duration::from_secs(1));
        bucket.wait(13).await;
        assert_eq!(start.elapsed(), Duration::from_millis(4250));
    }

    #[tokio::test(start_paused = true)]
    async fn cancelling_rate_limited_upload_releases_both_halves() {
        let (mut client, io) = tokio::io::duplex(128);
        let (writer, mut target) = tokio::io::duplex(128);
        client.write_all(&[1; 100]).await.unwrap();
        let limits = LimitFallback {
            bytes_per_sec: 1,
            ..Default::default()
        };
        assert!(
            tokio::time::timeout(
                Duration::from_secs(1),
                pump(io, writer, Bucket::new(&limits))
            )
            .await
            .is_err()
        );
        assert_eq!(target.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
    }
}
