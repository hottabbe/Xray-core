//! Pull-based download of one tagged Drive frame.

use std::{future::Future, io, time::Duration};

use bytes::{Buf, Bytes};
use http::{
    HeaderValue, Response, StatusCode,
    header::{ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, ETAG, RANGE},
};
use tokio::time::sleep;

use super::{
    DriveStorage, FILES, Result, TransportError, get, invalid_data, service, slots::BLOCK,
};

pub(super) const CHUNK: usize = 32 << 10;
pub(super) const MAX_FRAME: usize = 4 << 20;
const BLOCK_WIRE: usize = BLOCK + 8;

fn bad() -> TransportError {
    invalid_data("stale or invalid Drive media")
}

fn span(
    response: &Response<service::Body>,
    offset: usize,
    total: usize,
    saved_etag: Option<&HeaderValue>,
) -> Result<Option<(usize, Option<HeaderValue>)>> {
    let only = |key| {
        let mut values = response.headers().get_all(key).iter();
        let value = values.next();
        if values.next().is_some() {
            return Err(bad());
        }
        Ok(value)
    };
    if only(CONTENT_ENCODING)?.is_some_and(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity")) {
        return Err(bad());
    }
    let range = only(CONTENT_RANGE)?;
    let from = match response.status() {
        StatusCode::OK if range.is_none() => Some(0),
        StatusCode::PARTIAL_CONTENT if offset != 0 => range
            .filter(|v| **v == format!("bytes {offset}-{}/{total}", total - 1))
            .map(|_| offset),
        _ => return Err(bad()),
    };
    let length = only(CONTENT_LENGTH)?
        .map(|value| {
            let value = value.to_str().map_err(|_| bad())?;
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad());
            }
            value.parse::<usize>().map_err(|_| bad())
        })
        .transpose()?;
    let Some(from) = from.filter(|&from| length.is_none_or(|n| n == total - from)) else {
        // A shorter generation can be temporarily visible under the same ID.
        return Ok(None);
    };
    let etag = only(ETAG)?;
    if let Some(value) = etag {
        let tag = value.as_bytes();
        let opaque = tag.strip_prefix(b"W/").unwrap_or(tag);
        if opaque
            .strip_prefix(b"\"")
            .and_then(|value| value.strip_suffix(b"\""))
            .is_none_or(|value| {
                !value
                    .iter()
                    .all(|&b| b == 0x21 || (0x23..=0x7e).contains(&b) || b >= 0x80)
            })
            || saved_etag.is_some_and(|saved| saved != value)
        {
            return Err(bad());
        }
    }
    Ok(Some((from, etag.cloned())))
}

struct Reader<'a> {
    body: service::Body,
    pending: Bytes,
    rescue: Option<service::Rescue<'a>>,
}

impl Reader<'_> {
    async fn exact(&mut self, mut out: &mut [u8]) -> Result<()> {
        while !out.is_empty() {
            if self.pending.is_empty() {
                self.pending = self
                    .body
                    .chunk(self.rescue)
                    .await?
                    .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
            }
            let n = out.len().min(self.pending.len());
            let (dst, rest) = out.split_at_mut(n);
            self.pending.copy_to_slice(dst);
            out = rest;
        }
        Ok(())
    }
}

struct FrameRead {
    seq: i64,
    size: usize,
    pos: usize,
}

impl FrameRead {
    // Returns false if the first tag belongs to an older generation.
    async fn consume<F: Future<Output = Result<()>>>(
        &mut self,
        mut reader: Reader<'_>,
        from: usize,
        emit: &mut impl FnMut(Bytes) -> F,
    ) -> Result<bool> {
        let mut at = from;
        while at < self.size {
            let mut tag = [0; 8];
            reader.exact(&mut tag).await?;
            let actual = i64::from_be_bytes(tag);
            if actual != self.seq {
                return if at == from && (0..self.seq).contains(&actual) {
                    Ok(false)
                } else {
                    Err(bad())
                };
            }
            let end = (at + BLOCK).min(self.size);
            while at < end {
                let chunk = if at == 0 { 4 << 10 } else { CHUNK };
                let mut data = vec![0; chunk.min(end - at)];
                reader.exact(&mut data).await?;
                let next = at + data.len();
                if next > self.pos {
                    let skip = self.pos.saturating_sub(at);
                    emit(Bytes::from(data).slice(skip..)).await?;
                    self.pos = next;
                }
                at = next;
            }
        }
        if !reader.pending.is_empty() || reader.body.chunk(reader.rescue).await?.is_some() {
            return Err(bad());
        }
        Ok(true)
    }
}

impl DriveStorage {
    pub(super) async fn stream_media<F: Future<Output = Result<()>>>(
        &self,
        id: &str,
        seq: i64,
        size: usize,
        rescue: Option<service::Rescue<'_>>,
        mut emit: impl FnMut(Bytes) -> F,
    ) -> Result<()> {
        if !(1..=MAX_FRAME).contains(&size) {
            return Err(invalid_data("oversized Drive frame"));
        }
        let blocks = size.div_ceil(BLOCK);
        let total = size + blocks * 8;
        let mut frame = FrameRead { seq, size, pos: 0 };
        let mut stale = false;
        let mut alternate = false;
        let mut previous_start = None;
        let mut etag = None;
        for attempt in 0..service::ATTEMPTS {
            if attempt != 0 {
                sleep(Duration::from_millis(200)).await;
            }
            let start = frame.pos;
            // Resume at the tag of the block containing the first undelivered
            // byte; re-read the last block if only EOF is missing.
            let offset = (start / BLOCK).min(blocks - 1) * BLOCK_WIRE;
            let mut req = get(format!("{FILES}/{id}?alt=media&supportsAllDrives=true"))?;
            req.headers_mut()
                .insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
            if offset != 0 {
                let range = format!("bytes={offset}-{}", total - 1);
                req.headers_mut()
                    .insert(RANGE, range.parse().map_err(|_| bad())?);
            }
            let watchdog = rescue.filter(|_| attempt == 0);
            let response = self
                .api
                .media(req, total, watchdog, std::mem::take(&mut alternate))
                .await;
            let r = match response {
                Err(TransportError::TimedOut(d)) if d == service::RESCUE => {
                    alternate = true;
                    continue;
                }
                Err(TransportError::HttpStatus(404 | 416)) if !stale => {
                    stale = true;
                    continue;
                }
                r => r?,
            };
            let Some((from, response_tag)) = span(&r, offset, total, etag.as_ref())? else {
                if !stale {
                    stale = true;
                    continue;
                }
                break;
            };
            let reader = Reader {
                body: r.into_body(),
                pending: Bytes::new(),
                rescue: watchdog,
            };
            let result = frame
                .consume(reader, from / BLOCK_WIRE * BLOCK, &mut emit)
                .await;
            if frame.pos > start {
                etag = etag.or(response_tag);
                stale = false;
            }
            match result {
                Ok(true) => return Ok(()),
                Ok(false) if !stale => stale = true,
                Ok(false) => break,
                Err(TransportError::TimedOut(d)) if d == service::RESCUE => alternate = true,
                Err(ref e) if service::transient(e) => {
                    if previous_start.is_some_and(|previous| frame.pos <= previous) {
                        break;
                    }
                }
                Err(e) => return Err(e),
            }
            previous_start = Some(start);
        }
        Err(bad())
    }

    #[cfg(test)]
    pub(super) async fn frame_media(
        &self,
        id: &str,
        frame: &super::slots::Frame,
        size: usize,
        session: Option<&super::Session>,
    ) -> Result<Bytes> {
        let eligible = session.map(|session| session.media_eligible(frame.seq));
        let rescue = session
            .zip(eligible.as_ref())
            .map(|(session, gate)| session.watchdog(gate));
        let mut data = Vec::new();
        self.stream_media(id, frame.seq, size, rescue, |chunk| {
            data.extend_from_slice(&chunk);
            std::future::ready(Ok(()))
        })
        .await?;
        Ok(data.into())
    }
}
