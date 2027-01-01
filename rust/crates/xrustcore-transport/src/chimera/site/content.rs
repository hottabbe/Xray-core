use std::{
    fs::File,
    io::{self, Seek, SeekFrom},
    time::SystemTime,
};

use bytes::Bytes;
use futures_util::stream;
use http::{HeaderMap, HeaderValue, Response, StatusCode as Status, header};
use time::{Date, Month, OffsetDateTime, Time};
use tokio::io::{AsyncReadExt, AsyncSeekExt};

use super::{Reply, error};
use crate::{chimera::connection::Outgoing, http_mime};

fn trim(bytes: &[u8]) -> &[u8] {
    let first = bytes
        .iter()
        .position(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'));
    let last = bytes
        .iter()
        .rposition(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'));
    match (first, last) {
        (Some(first), Some(last)) => &bytes[first..=last],
        _ => &[],
    }
}

fn scan_etag(value: &[u8]) -> Option<(&[u8], &[u8])> {
    let value = trim(value);
    let quoted = value.strip_prefix(b"W/").unwrap_or(value);
    let end = quoted
        .strip_prefix(b"\"")?
        .iter()
        .position(|&b| b != 0x21 && !(0x23..=0x7e).contains(&b) && b < 0x80)?
        + 1;
    if quoted[end] != b'"' {
        return None;
    }
    Some(value.split_at(value.len() - quoted.len() + end + 1))
}

fn tag_matches(mut value: &[u8], tag: &[u8], weak: bool) -> bool {
    loop {
        value = trim(value);
        if let Some(rest) = value.strip_prefix(b",") {
            value = rest;
            continue;
        }
        if value.starts_with(b"*") {
            return true;
        }
        let Some((candidate, rest)) = scan_etag(value) else {
            return false;
        };
        if candidate == tag || weak && candidate.strip_prefix(b"W/") == Some(tag) {
            return true;
        }
        value = rest;
    }
}

const WEEK: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn date(value: &[u8]) -> Option<i64> {
    let value = std::str::from_utf8(value).ok()?;
    let mut fields = value.split_ascii_whitespace();
    let weekday = fields.next()?;
    let first = fields.next()?;
    let (day, month, year, clock) = if let Some(short) = weekday.strip_suffix(',') {
        if WEEK.iter().any(|d| d.eq_ignore_ascii_case(short)) {
            let (month, year, clock) = (fields.next()?, fields.next()?, fields.next()?);
            if fields.next()? != "GMT" {
                return None;
            }
            (first, month, year, clock)
        } else {
            let full_days = [
                "Monday",
                "Tuesday",
                "Wednesday",
                "Thursday",
                "Friday",
                "Saturday",
                "Sunday",
            ];
            if !full_days.iter().any(|d| d.eq_ignore_ascii_case(short)) {
                return None;
            }
            let (day, rest) = first.split_once('-')?;
            let (month, year) = rest.split_once('-')?;
            let clock = fields.next()?;
            let zone = fields.next()?;
            if !matches!(zone, "GMT" | "UTC") || year.len() != 2 {
                return None;
            }
            (day, month, year, clock)
        }
    } else {
        if !WEEK.iter().any(|d| d.eq_ignore_ascii_case(weekday)) {
            return None;
        }
        let (day, clock, year) = (fields.next()?, fields.next()?, fields.next()?);
        (day, first, year, clock)
    };
    if fields.next().is_some() || !year.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut parsed_year: i32 = year.parse().ok()?;
    match (year.len(), first.contains('-')) {
        (2, true) => parsed_year += if parsed_year < 69 { 2000 } else { 1900 },
        (4, false) => (),
        _ => return None,
    }
    let month = MONTHS.iter().position(|m| m.eq_ignore_ascii_case(month))?;
    let month = Month::try_from((month + 1) as u8).ok()?;
    let (hour, clock) = clock.split_once(':')?;
    let (minute, second) = clock.split_once(':')?;
    let time = Time::from_hms(
        hour.parse().ok()?,
        minute.parse().ok()?,
        second.parse().ok()?,
    )
    .ok()?;
    let date = Date::from_calendar_date(parsed_year, month, day.parse().ok()?).ok()?;
    Some(date.with_time(time).assume_utc().unix_timestamp())
}

fn last_modified(time: OffsetDateTime) -> String {
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        WEEK[usize::from(time.weekday().number_days_from_monday())],
        time.day(),
        MONTHS[usize::from(u8::from(time.month()) - 1)],
        time.year(),
        time.hour(),
        time.minute(),
        time.second()
    )
}

fn get(headers: &HeaderMap, key: header::HeaderName) -> &[u8] {
    headers.get(key).map_or(b"", HeaderValue::as_bytes)
}

fn preconditions(headers: &HeaderMap, tag: &[u8], modified: Option<i64>) -> Status {
    let if_match = get(headers, header::IF_MATCH);
    let failed = if if_match.is_empty() {
        modified
            .zip(date(get(headers, header::IF_UNMODIFIED_SINCE)))
            .is_some_and(|(modified, date)| modified > date)
    } else {
        !tag_matches(if_match, tag, false)
    };
    if failed {
        return Status::PRECONDITION_FAILED;
    }
    let none_match = get(headers, header::IF_NONE_MATCH);
    let unmodified = if none_match.is_empty() {
        modified
            .zip(date(get(headers, header::IF_MODIFIED_SINCE)))
            .is_some_and(|(modified, date)| modified <= date)
    } else {
        tag_matches(none_match, tag, true)
    };
    if unmodified {
        Status::NOT_MODIFIED
    } else {
        Status::OK
    }
}

#[derive(Clone, Copy)]
struct Range {
    start: u64,
    len: u64,
}

impl Range {
    fn content_range(self, size: u64) -> String {
        let end = i128::from(self.start) + i128::from(self.len) - 1;
        format!("bytes {}-{end}/{size}", self.start)
    }
}

#[derive(Debug)]
enum RangeError {
    Invalid,
    NoOverlap,
}

fn number(value: &[u8]) -> Result<u64, RangeError> {
    std::str::from_utf8(value)
        .ok()
        .and_then(|value| value.parse::<i64>().ok())
        .and_then(|n| n.try_into().ok())
        .ok_or(RangeError::Invalid)
}

fn ranges(value: &[u8], size: u64) -> Result<Vec<Range>, RangeError> {
    if value.is_empty() {
        return Ok(Vec::new());
    }
    let value = value.strip_prefix(b"bytes=").ok_or(RangeError::Invalid)?;
    let items = value.split(|&b| b == b',');
    // net/http's default httpservecontentmaxranges.
    if items.clone().take(201).count() > 200 {
        return Ok(Vec::new());
    }
    let mut ranges = Vec::new();
    let mut no_overlap = false;
    for item in items.map(trim).filter(|item| !item.is_empty()) {
        let separator = item
            .iter()
            .position(|&b| b == b'-')
            .ok_or(RangeError::Invalid)?;
        let (start, end) = (trim(&item[..separator]), trim(&item[separator + 1..]));
        if start.is_empty() {
            if end.starts_with(b"-") {
                return Err(RangeError::Invalid);
            }
            let len = number(end)?.min(size);
            ranges.push(Range {
                start: size - len,
                len,
            });
            continue;
        }
        let start = number(start)?;
        if start >= size {
            no_overlap = true;
            continue;
        }
        let end = if end.is_empty() {
            size - 1
        } else {
            number(end)?.min(size - 1)
        };
        if end < start {
            return Err(RangeError::Invalid);
        }
        ranges.push(Range {
            start,
            len: end - start + 1,
        });
    }
    if no_overlap && ranges.is_empty() && size != 0 {
        return Err(RangeError::NoOverlap);
    }
    if ranges.iter().map(|r| u128::from(r.len)).sum::<u128>() > u128::from(size) {
        ranges.clear();
    }
    Ok(ranges)
}

fn multipart(
    file: File,
    ranges: &[Range],
    kind: &str,
    size: u64,
    reply: &mut Reply,
    head: bool,
) -> io::Result<u64> {
    use data_encoding::HEXLOWER;

    let mut random = [0; 30];
    xrustcore_util::fill_random(&mut random)?;
    let boundary = HEXLOWER.encode(&random);
    reply.headers_mut().insert(
        header::CONTENT_TYPE,
        format!("multipart/byteranges; boundary={boundary}")
            .try_into()
            .unwrap(),
    );
    let parts: Vec<_> = ranges
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let separator = if i == 0 { "" } else { "\r\n" };
            let range = r.content_range(size);
            let prefix = format!(
                "{separator}--{boundary}\r\nContent-Range: {range}\r\nContent-Type: {kind}\r\n\r\n"
            );
            (*r, Bytes::from(prefix))
        })
        .collect();
    let tail = Bytes::from(format!("\r\n--{boundary}--\r\n"));
    let length = parts
        .iter()
        .map(|(range, prefix)| range.len + prefix.len() as u64)
        .sum::<u64>()
        + tail.len() as u64;
    if !head {
        let state = (
            tokio::fs::File::from_std(file),
            parts.into_iter(),
            0,
            Some(tail),
        );
        let body = stream::try_unfold(state, |(mut file, mut parts, left, mut tail)| async move {
            let (bytes, left) = if left != 0 {
                let mut chunk = vec![0; left.min(16 * 1024) as usize];
                let n = file.read(&mut chunk).await?;
                if n == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                chunk.truncate(n);
                (Bytes::from(chunk), left - n as u64)
            } else if let Some((range, prefix)) = parts.next() {
                file.seek(SeekFrom::Start(range.start)).await?;
                (prefix, range.len)
            } else if let Some(tail) = tail.take() {
                (tail, 0)
            } else {
                return Ok(None);
            };
            Ok(Some((bytes, (file, parts, left, tail))))
        });
        *reply.body_mut() = Outgoing::Multipart(Box::pin(body), length);
    }
    Ok(length)
}

fn range_error(error_kind: RangeError, head: bool, size: u64) -> Reply {
    let message = match error_kind {
        RangeError::Invalid => "invalid range\n",
        RangeError::NoOverlap => "invalid range: failed to overlap\n",
    };
    let mut reply = error(Status::RANGE_NOT_SATISFIABLE, head, message);
    if matches!(error_kind, RangeError::NoOverlap) {
        reply.headers_mut().insert(
            header::CONTENT_RANGE,
            format!("bytes */{size}").try_into().unwrap(),
        );
    }
    reply
}

pub(super) fn file_reply(
    mut file: File,
    name: &str,
    head: bool,
    missing: bool,
    headers: &HeaderMap,
) -> Option<Reply> {
    let info = file.metadata().ok()?;
    if !info.is_file() {
        return None;
    }
    let size = info.len();
    // Chimera sets a type before ServeContent, removing charset parameters.
    // For unknown extensions this deliberately disables ServeContent's sniff.
    let kind = http_mime::extension_type(name).map_or("application/octet-stream", |value| {
        value.split(';').next().unwrap().trim()
    });
    let mut reply = Response::new(Outgoing::Fixed(Bytes::new()));
    reply
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
    let mut length = size;
    if missing {
        *reply.status_mut() = Status::NOT_FOUND;
    } else {
        let modified = info.modified().ok().and_then(|time| {
            let nanos = match time.duration_since(SystemTime::UNIX_EPOCH) {
                Ok(duration) => duration.as_nanos() as i128,
                Err(error) => -(error.duration().as_nanos() as i128),
            };
            OffsetDateTime::from_unix_timestamp_nanos(nanos).ok()
        });
        let secs = modified.map_or(0, OffsetDateTime::unix_timestamp);
        let tag = format!(
            "\"{}-{size:x}\"",
            if secs < 0 {
                format!("-{:x}", secs.unsigned_abs())
            } else {
                format!("{secs:x}")
            }
        );
        reply
            .headers_mut()
            .insert(header::ETAG, HeaderValue::from_str(&tag).ok()?);
        const GO_ZERO_TIME: i128 = -62_135_596_800_000_000_000;
        let known = modified.filter(|t| !matches!(t.unix_timestamp_nanos(), 0 | GO_ZERO_TIME));
        if let Some(time) = known {
            reply
                .headers_mut()
                .insert(header::LAST_MODIFIED, last_modified(time).try_into().ok()?);
        }
        *reply.status_mut() = preconditions(
            headers,
            tag.as_bytes(),
            known.map(OffsetDateTime::unix_timestamp),
        );
        match reply.status() {
            Status::NOT_MODIFIED => {
                reply.headers_mut().remove(header::CONTENT_TYPE);
                reply.headers_mut().remove(header::LAST_MODIFIED);
                return Some(reply);
            }
            Status::PRECONDITION_FAILED => {
                // net/http computes that length on GET; there is no body
                // write from which to infer it on HEAD.
                if !head {
                    reply.headers_mut().insert(header::CONTENT_LENGTH, 0.into());
                }
                return Some(reply);
            }
            _ => (),
        }
        let if_range = get(headers, header::IF_RANGE);
        if if_range.is_empty()
            || scan_etag(if_range).map_or_else(
                || {
                    date(if_range).is_some_and(|d| {
                        modified.is_some_and(|t| t.unix_timestamp_nanos() != GO_ZERO_TIME)
                            && d == secs
                    })
                },
                |(candidate, _)| candidate == tag.as_bytes(),
            )
        {
            let ranges = match ranges(get(headers, header::RANGE), size) {
                Ok(ranges) => ranges,
                Err(err) => return Some(range_error(err, head, size)),
            };
            match ranges[..] {
                [] => (),
                [range] => {
                    if file.seek(SeekFrom::Start(range.start)).is_err() {
                        return Some(range_error(RangeError::Invalid, head, size));
                    }
                    *reply.status_mut() = Status::PARTIAL_CONTENT;
                    reply.headers_mut().insert(
                        header::CONTENT_RANGE,
                        range.content_range(size).try_into().ok()?,
                    );
                    length = range.len;
                }
                _ => {
                    *reply.status_mut() = Status::PARTIAL_CONTENT;
                    length = match multipart(file, &ranges, kind, size, &mut reply, head) {
                        Ok(length) => length,
                        Err(_) => {
                            return Some(error(
                                Status::INTERNAL_SERVER_ERROR,
                                head,
                                "cannot generate multipart boundary\n",
                            ));
                        }
                    };
                    reply
                        .headers_mut()
                        .insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
                    reply
                        .headers_mut()
                        .insert(header::CONTENT_LENGTH, length.into());
                    return Some(reply);
                }
            }
        }
        reply
            .headers_mut()
            .insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    }
    reply
        .headers_mut()
        .insert(header::CONTENT_LENGTH, length.into());
    if !head {
        *reply.body_mut() = Outgoing::file(file, length);
    }
    Some(reply)
}
