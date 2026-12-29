//! Short-request 16KB-Breaker protocol. Each operation has its own HTTP/2
//! connection; only the ticket budget is shared.

mod client;
mod server;

use std::{collections::BTreeMap, io, time::Duration};

use bytes::Bytes;
use http::{Method, Request, header};
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    time::timeout,
};
use xrustcore_util::fill_random;

use super::{ClientPlan, headers::valid_escapes};
use crate::TransportError;

pub use client::{BreakerClient, Exchange};
pub(super) use server::Sessions;

pub const MAX_CHUNK: usize = 11264;
pub const MIN_CHUNK: usize = 8192;
pub const WINDOW: usize = 8;
const IDLE: Duration = Duration::from_secs(20);
const BURST: Duration = Duration::from_secs(3);
const WAIT: Duration = Duration::from_secs(5);
const EOF: &str = "x-chimera-eof";

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Id(String);

impl Id {
    pub fn generate() -> io::Result<Self> {
        let mut bytes = [0; 16];
        fill_random(&mut bytes)?;
        Ok(Self(format!("{:032x}", u128::from_be_bytes(bytes))))
    }

    pub fn parse(s: &str) -> Option<Self> {
        (s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())).then(|| Self(s.to_owned()))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    Open,
    Close,
    Up(u64),
    Down { seq: u64, ack: u64, active: bool },
}

fn decode(s: &str) -> Option<String> {
    if !valid_escapes(s) {
        return None;
    }
    Some(
        percent_decode_str(&s.replace('+', " "))
            .decode_utf8()
            .ok()?
            .into_owned(),
    )
}

fn query(raw: &str) -> BTreeMap<String, Vec<String>> {
    let mut result = BTreeMap::<String, Vec<String>>::new();
    for pair in raw.split('&').filter(|p| !p.is_empty() && !p.contains(';')) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if let (Some(k), Some(v)) = (decode(key), decode(value)) {
            result.entry(k).or_default().push(v);
        }
    }
    result
}

fn escape(s: &str) -> String {
    const SET: &percent_encoding::AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'.')
        .remove(b'_')
        .remove(b'~');
    utf8_percent_encode(s, SET).to_string().replace("%20", "+")
}

impl Operation {
    /// Outer None is ordinary cover traffic. An invalid operation with a
    /// nonempty hray16 is rejected even when the site has a matching file.
    pub(super) fn parse(method: &Method, raw: &str) -> Option<Result<(Id, Self), ()>> {
        let q = query(raw);
        let get = |key| {
            q.get(key)
                .and_then(|v| v.first())
                .map(String::as_str)
                .unwrap_or_default()
        };
        let id = get("hray16");
        if id.is_empty() {
            return None;
        }
        let number = |key| {
            let s = get(key);
            if !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(());
            }
            s.parse::<u64>().map_err(|_| ())
        };
        Some((|| {
            let id = Id::parse(id).ok_or(())?;
            let op = match (method, get("op")) {
                (&Method::POST, "open") => Self::Open,
                (&Method::POST, "close") => Self::Close,
                (&Method::POST, "up") => Self::Up(number("seq")?),
                (&Method::GET, "down") => {
                    let (seq, ack) = (number("seq")?, number("ack")?);
                    if ack > seq || seq - ack >= WINDOW as u64 {
                        return Err(());
                    }
                    Self::Down {
                        seq,
                        ack,
                        active: get("active") == "1",
                    }
                }
                _ => return Err(()),
            };
            Ok((id, op))
        })())
    }

    pub fn request(
        self,
        plan: &ClientPlan,
        id: &Id,
        body: Bytes,
    ) -> Result<Request<Bytes>, TransportError> {
        if !matches!(
            (self, body.len()),
            (Self::Up(_), 1..=MAX_CHUNK) | (Self::Open | Self::Close | Self::Down { .. }, 0)
        ) {
            return Err(TransportError::Chimera("invalid breaker request size"));
        }
        let mut q = query(&plan.config.query);
        let mut set = |key: &str, value: String| {
            q.insert(key.to_owned(), vec![value]);
        };
        set("hray16", id.0.clone());
        let (method, op) = match self {
            Self::Open => (Method::POST, "open"),
            Self::Close => (Method::POST, "close"),
            Self::Up(seq) => {
                set("seq", seq.to_string());
                (Method::POST, "up")
            }
            Self::Down { seq, ack, active } => {
                if ack > seq || seq - ack >= WINDOW as u64 {
                    return Err(TransportError::Chimera("invalid breaker download window"));
                }
                set("seq", seq.to_string());
                set("ack", ack.to_string());
                if active {
                    set("active", "1".into());
                }
                (Method::GET, "down")
            }
        };
        set("op", op.into());
        let encoded = q
            .iter()
            .flat_map(|(k, vs)| {
                vs.iter()
                    .map(move |v| format!("{}={}", escape(k), escape(v)))
            })
            .collect::<Vec<_>>()
            .join("&");
        let mut req = plan.request(method, &plan.config.breaker_path(), &encoded)?;
        if req.method() == Method::POST {
            req.headers_mut()
                .insert(header::CONTENT_LENGTH, body.len().into());
        }
        Ok(req.map(|_| body))
    }

    fn timeout(self) -> Duration {
        match self {
            Self::Close => Duration::from_secs(2),
            Self::Down { active: false, .. } => IDLE + Duration::from_secs(2),
            _ => WAIT,
        }
    }
}

#[derive(Clone, Default)]
struct Chunk {
    data: Bytes,
    eof: bool,
}

async fn batch(
    reader: &mut (impl AsyncRead + Unpin),
    max: usize,
    delay: Duration,
) -> io::Result<Chunk> {
    let mut buf = vec![0; max];
    let mut n = reader.read(&mut buf).await?;
    let mut eof = n == 0;
    if !eof && n < max {
        // One absolute deadline for the whole tail. Preserve partial bytes
        // if the deadline expires between two successful reads.
        if let Ok(result) = timeout(delay, async {
            while n < max {
                let m = reader.read(&mut buf[n..]).await?;
                if m == 0 {
                    eof = true;
                    break;
                }
                n += m;
            }
            io::Result::Ok(())
        })
        .await
        {
            result?;
        }
    }
    buf.truncate(n);
    Ok(Chunk {
        data: Bytes::from(buf),
        eof,
    })
}

async fn read_chunk(reader: &mut (impl AsyncRead + Unpin), upload: bool) -> io::Result<Chunk> {
    let max = if upload {
        MAX_CHUNK
    } else {
        fastrand::usize(MIN_CHUNK..=MAX_CHUNK)
    };
    batch(reader, max, Duration::from_millis(fastrand::u64(5..=15))).await
}
