//! PROXY headers are sent once, outside TLS. Read exactly one bounded header,
//! even when the next mask (or ClientHello) arrived in the same TCP segment.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::{BoxStream, InvalidMask, StreamAddr, TransportError, UnsupportedSetting, ip_socket};
use crate::AsyncStream;

const MAGIC: &[u8] = b"\r\n\r\n\0\r\nQUIT\n";
const INVALID: TransportError = InvalidMask("malformed PROXY header");
type Endpoints = (SocketAddr, SocketAddr);

fn v6(ip: IpAddr) -> Ipv6Addr {
    match ip {
        IpAddr::V4(ip) => ip.to_ipv6_mapped(),
        IpAddr::V6(ip) => ip,
    }
}

fn encode(version: u32, src: SocketAddr, dst: SocketAddr) -> Vec<u8> {
    let (a, b) = (src.ip().to_canonical(), dst.ip().to_canonical());
    let (p, q) = (src.port(), dst.port());
    let mut out = MAGIC.to_vec();
    match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            if version == 1 {
                return format!("PROXY TCP4 {a} {b} {p} {q}\r\n").into_bytes();
            }
            out.extend([0x21, 0x11, 0, 12]);
            out.extend(a.octets());
            out.extend(b.octets());
        }
        _ => {
            let (a, b) = (v6(a), v6(b));
            if version == 1 {
                return format!("PROXY TCP6 {a} {b} {p} {q}\r\n").into_bytes();
            }
            out.extend([0x21, 0x21, 0, 36]);
            out.extend(a.octets());
            out.extend(b.octets());
        }
    }
    out.extend(p.to_be_bytes());
    out.extend(q.to_be_bytes());
    out
}

pub(super) async fn write(
    stream: &mut BoxStream,
    source: Option<SocketAddr>,
    version: u32,
) -> Result<(), TransportError> {
    let src = source.or(ip_socket(stream.local_addr()?));
    let dst = ip_socket(stream.peer_addr()?);
    let (Some(src), Some(dst)) = (src, dst) else {
        return Err(UnsupportedSetting("PROXY requires TCP/IP endpoints"));
    };
    stream.write_all(&encode(version, src, dst)).await?;
    stream.flush().await?;
    Ok(())
}

fn parse_line(line: &[u8]) -> Result<Option<Endpoints>, TransportError> {
    let line = str::from_utf8(line).map_err(|_| INVALID)?;
    let mut fields = line.strip_suffix("\r\n").ok_or(INVALID)?.split(' ');
    if fields.next() != Some("PROXY") {
        return Err(INVALID);
    }
    let v4 = match fields.next() {
        Some("UNKNOWN") => return Ok(None),
        Some("TCP4") => true,
        Some("TCP6") => false,
        _ => return Err(INVALID),
    };
    let mut ip = || {
        fields
            .next()
            .and_then(|s| s.parse::<IpAddr>().ok())
            .filter(|ip| ip.is_ipv4() == v4)
            .map(|ip| ip.to_canonical())
            .ok_or(INVALID)
    };
    let (src, dst) = (ip()?, ip()?);
    let mut port = || {
        fields
            .next()
            .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|s| s.parse().ok())
            .ok_or(INVALID)
    };
    let pair = (SocketAddr::new(src, port()?), SocketAddr::new(dst, port()?));
    if fields.next().is_some() {
        return Err(INVALID);
    }
    Ok(Some(pair))
}

fn parse_binary(cmd: u8, family: u8, body: &[u8]) -> Result<Option<Endpoints>, TransportError> {
    if cmd == 0x20 {
        return Ok(None); // LOCAL: ignore the entire address block, including TLVs
    }
    if cmd != 0x21 {
        return Err(INVALID);
    }
    let (src, dst, ports) = match family {
        0 => return Ok(None), // UNSPEC
        0x11 => {
            let (ips, rest) = body.split_first_chunk::<8>().ok_or(INVALID)?;
            let [a, b, c, d, e, f, g, h] = *ips;
            (
                IpAddr::V4(Ipv4Addr::new(a, b, c, d)),
                IpAddr::V4(Ipv4Addr::new(e, f, g, h)),
                rest,
            )
        }
        0x21 => {
            let (a, rest) = body.split_first_chunk::<16>().ok_or(INVALID)?;
            let (b, rest) = rest.split_first_chunk::<16>().ok_or(INVALID)?;
            (
                IpAddr::from(*a).to_canonical(),
                IpAddr::from(*b).to_canonical(),
                rest,
            )
        }
        _ => return Err(INVALID),
    };
    let (&[a, b, c, d], mut extra) = ports.split_first_chunk::<4>().ok_or(INVALID)?;
    while !extra.is_empty() {
        let (&[_, hi, lo], rest) = extra.split_first_chunk::<3>().ok_or(INVALID)?;
        extra = rest
            .get(u16::from_be_bytes([hi, lo]) as usize..)
            .ok_or(INVALID)?;
    }
    Ok(Some((
        SocketAddr::new(src, u16::from_be_bytes([a, b])),
        SocketAddr::new(dst, u16::from_be_bytes([c, d])),
    )))
}

async fn decode(
    stream: &mut (impl AsyncRead + Unpin),
) -> Result<Option<Endpoints>, TransportError> {
    let mut buf = [0; 107];
    buf[0] = stream.read_u8().await?;
    match buf[0] {
        b'P' => {
            for i in 1..buf.len() {
                buf[i] = stream.read_u8().await?;
                if buf[i] == b'\n' {
                    return parse_line(&buf[..=i]);
                }
            }
            Err(INVALID)
        }
        b'\r' => {
            stream.read_exact(&mut buf[1..16]).await?;
            if &buf[..12] != MAGIC || !matches!(buf[12], 0x20 | 0x21) {
                return Err(INVALID);
            }
            let n = u16::from_be_bytes([buf[14], buf[15]]) as usize;
            let mut body = vec![0; n];
            stream.read_exact(&mut body).await?;
            parse_binary(buf[12], buf[13], &body)
        }
        _ => Err(INVALID),
    }
}

pub(super) async fn read(mut inner: BoxStream) -> Result<BoxStream, TransportError> {
    match decode(&mut inner).await? {
        Some((peer, local)) => Ok(Box::new(Proxied { inner, peer, local })),
        None => Ok(inner),
    }
}

struct Proxied {
    inner: BoxStream,
    peer: SocketAddr,
    local: SocketAddr,
}

impl AsyncStream for Proxied {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(Some(StreamAddr::Ip(self.peer)))
    }
    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(Some(StreamAddr::Ip(self.local)))
    }
}

impl AsyncRead for Proxied {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Proxied {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn go_headers_and_every_truncation() {
        let dst = "198.51.100.2:443".parse().unwrap();
        for (src, v1, v2) in [
            ("192.0.2.1:12345", "PROXY TCP4 192.0.2.1 198.51.100.2 12345 443\r\n",
             &b"\x21\x11\0\x0c\xc0\0\x02\x01\xc6\x33\x64\x02\x30\x39\x01\xbb"[..]),
            ("[2001:db8::1]:12345", "PROXY TCP6 2001:db8::1 ::ffff:198.51.100.2 12345 443\r\n",
             &b"\x21\x21\0\x24\x20\x01\x0d\xb8\0\0\0\0\0\0\0\0\0\0\0\x01\0\0\0\0\0\0\0\0\0\0\xff\xff\xc6\x33\x64\x02\x30\x39\x01\xbb"[..]),
        ] {
            let src = src.parse().unwrap();
            for (version, mut wire) in [(1, v1.as_bytes().to_vec()), (2, [MAGIC, v2].concat())] {
                assert_eq!(encode(version, src, dst), wire);
                for n in 0..wire.len() {
                    assert!(decode(&mut &wire[..n]).await.is_err());
                }
                wire.push(22);
                let mut bytes = &wire[..];
                assert_eq!(decode(&mut bytes).await.unwrap(), Some((src,dst)));
                assert_eq!(bytes, [22]);
            }
        }
    }

    #[tokio::test]
    async fn require_valid_addresses_limits_and_tlvs() {
        let mut wire = encode(2, "[::1]:2".parse().unwrap(), "[::2]:0".parse().unwrap());
        wire.extend([1, 0, 2, b'h', b'2']);
        wire[15] += 5;
        assert!(decode(&mut &wire[..]).await.unwrap().is_some());
        wire[54] = 3;
        assert!(decode(&mut &wire[..]).await.is_err());
        wire[12] = 0x20;
        assert_eq!(decode(&mut &wire[..]).await.unwrap(), None);
        assert_eq!(decode(&mut &b"PROXY UNKNOWN\r\n"[..]).await.unwrap(), None);
        for bad in [
            "GET /\r\n",
            "PROXY TCP6 ::1 0.0.0.0 0 1\r\n",
            "PROXY TCP4 1.2.3.4 1.2.3.4 0 65536\r\n",
            &format!("PROXY UNKNOWN {}\r\n", "a".repeat(100)),
        ] {
            assert!(decode(&mut bad.as_bytes()).await.is_err());
        }
        let mut rng = fastrand::Rng::with_seed(11);
        for n in 0..2048 {
            let mut buf = vec![0; n % 128];
            rng.fill(&mut buf);
            let _ = parse_binary(0x21, if n % 2 == 0 { 0x11 } else { 0x21 }, &buf);
            let _ = parse_line(&buf);
        }
    }
}
