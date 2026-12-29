//! Bounded protocol detection on decrypted, decoded target traffic.

mod config;
mod http;
mod quic;
mod tls;

pub(crate) use config::Sniffing;
pub use quic::sniff_quic;

use std::time::Duration;

use tokio::{
    io::{AsyncRead, AsyncReadExt},
    time::timeout,
};

/// Protocol metadata recognized in the initial payload.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Sniffed {
    pub protocol: &'static str,
    pub domain: Option<String>,
}

/// Whether there is enough data to classify the stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Detection {
    Matched(Sniffed),
    NeedMore,
    NotMatched,
}

const MAX_PREFIX: usize = 32 * 1024;
const TCP_TIMEOUT: Duration = Duration::from_millis(200);
const BITTORRENT: &[u8] = b"\x13BitTorrent protocol";

/// Classify a TCP payload prefix. HTTP/1.x uses Go's `http1` protocol label.
pub fn sniff_tcp(prefix: &[u8]) -> Detection {
    match prefix.first() {
        None => Detection::NeedMore,
        Some(0x16) => match tls::sniff(&prefix[..prefix.len().min(MAX_PREFIX)]) {
            Detection::NeedMore if prefix.len() >= MAX_PREFIX => Detection::NotMatched,
            result => result,
        },
        Some(0x13) if prefix.starts_with(BITTORRENT) => bittorrent(),
        Some(0x13) if BITTORRENT.starts_with(prefix) => Detection::NeedMore,
        Some(_) => http::sniff(prefix),
    }
}

/// Recognize a uTP v1 SYN datagram, including its optional extension chain.
pub fn sniff_utp(packet: &[u8]) -> Detection {
    if packet.len() < 20 || packet[0] != 0x41 || packet[8..12] != [0; 4] {
        return Detection::NotMatched;
    }
    let mut extension = packet[1];
    let mut rest = &packet[20..];
    while extension != 0 {
        let [next, length, ..] = rest else {
            return Detection::NotMatched;
        };
        let length = usize::from(*length);
        match extension {
            1 if length >= 4 && length.is_multiple_of(4) => {}
            2 if length == 8 => {}
            _ => return Detection::NotMatched,
        }
        let Some(tail) = rest.get(2 + length..) else {
            return Detection::NotMatched;
        };
        extension = *next;
        rest = tail;
    }
    if rest.is_empty() {
        bittorrent()
    } else {
        Detection::NotMatched
    }
}

pub(crate) fn sniff_udp(payload: &[u8]) -> Option<Sniffed> {
    let result = if payload.first().is_some_and(|byte| byte & 0xc0 == 0xc0) {
        sniff_quic(payload)
    } else {
        sniff_utp(payload)
    };
    match result {
        Detection::Matched(result) => Some(result),
        _ => None,
    }
}

fn bittorrent() -> Detection {
    Detection::Matched(Sniffed {
        protocol: "bittorrent",
        domain: None,
    })
}

fn valid_name(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
}

pub(crate) async fn inspect_tcp(
    reader: &mut (dyn AsyncRead + Unpin + Send),
    prefix: &mut Vec<u8>,
) -> Option<Sniffed> {
    timeout(TCP_TIMEOUT, async {
        let mut chunk = [0; 4096];
        loop {
            match sniff_tcp(prefix) {
                Detection::Matched(result) => return Some(result),
                Detection::NotMatched => return None,
                Detection::NeedMore => {}
            }
            let limit = MAX_PREFIX.saturating_sub(prefix.len()).min(chunk.len());
            if limit == 0 {
                return None;
            }
            // `read` is cancellation-safe. Bytes from each successful read
            // are committed before awaiting any subsequent read.
            let len = reader.read(&mut chunk[..limit]).await.ok()?;
            if len == 0 {
                return None;
            }
            prefix.extend_from_slice(&chunk[..len]);
        }
    })
    .await
    .ok()
    .flatten()
}
