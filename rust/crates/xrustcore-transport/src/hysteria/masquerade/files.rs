//! FileServer / ServeContent. Resolve, stat and sniff on the blocking pool.
//! Keep the opened descriptor through the last DATA frame, including seeks
//! between multipart ranges. A cancelled request drops the transfer directly.

use std::{
    fs::{File, Metadata},
    io::{self, SeekFrom},
    ops::Range,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use bytes::Bytes;
use h3::error::Code;
use http::{HeaderName, HeaderValue, Method, Request, Response, StatusCode as Status, header};
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, percent_encode};
use rustix::fs::{AtFlags, Dir, FileType, statat};
use tokio::io::{AsyncReadExt, AsyncSeekExt};

use super::{RequestStream, TransportError, add_date, fixed, mime, not_found, site, valid_escapes};

type Reply = Response<Body>;

enum Body {
    Bytes(Bytes),
    File(File, Vec<Part>),
}

enum Part {
    Framing(Bytes),
    Data(Range<u64>),
}

pub(super) async fn serve(
    root: Arc<File>,
    req: Request<()>,
    mut stream: RequestStream,
) -> Result<(), TransportError> {
    let head = req.method() == Method::HEAD;
    let response = tokio::task::spawn_blocking(move || resolve(&root, &req)).await?;
    let (mut parts, body) = response.into_parts();
    add_date(&mut parts.headers)?;
    if let Body::Bytes(data) = &body
        && parts.status != Status::NOT_MODIFIED
        && (head || data.len() < 4096)
    {
        // quic-go computes this on Finish for buffered responses.
        parts
            .headers
            .insert(header::CONTENT_LENGTH, data.len().into());
    }
    stream
        .send_response(Response::from_parts(parts, ()))
        .await?;
    if !head && let Err(error) = send(body, &mut stream).await {
        stream.stop_stream(Code::H3_INTERNAL_ERROR);
        return Err(error);
    }
    stream.finish().await?;
    Ok(())
}

async fn send(body: Body, stream: &mut RequestStream) -> Result<(), TransportError> {
    match body {
        Body::Bytes(data) => {
            for chunk in data.chunks(32 * 1024) {
                stream.send_data(Bytes::copy_from_slice(chunk)).await?;
            }
        }
        Body::File(file, parts) => {
            let mut file = tokio::fs::File::from_std(file);
            for part in parts {
                match part {
                    Part::Framing(data) => stream.send_data(data).await?,
                    Part::Data(range) => {
                        file.seek(SeekFrom::Start(range.start)).await?;
                        let mut left = range.end - range.start;
                        while left != 0 {
                            let mut chunk = vec![0; left.min(32 * 1024) as usize];
                            file.read_exact(&mut chunk).await?;
                            left -= chunk.len() as u64;
                            stream.send_data(chunk.into()).await?;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn empty(status: Status) -> Reply {
    let mut reply = Response::new(Body::Bytes(Bytes::new()));
    *reply.status_mut() = status;
    reply
}

fn error(status: Status, message: &'static str) -> Reply {
    let mut reply = fixed(status, message).map(Body::Bytes);
    reply.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    reply
}

fn redirect(uri: &http::Uri, mut location: String) -> Reply {
    // Escaped slashes make relative redirects ambiguous (Go localRedirect).
    if uri.path().to_ascii_lowercase().contains("%2f") {
        return not_found().map(Body::Bytes);
    }
    if let Some(query) = uri.query().filter(|q| !q.is_empty()) {
        location.push('?');
        location.push_str(query);
    }
    let Ok(value) = HeaderValue::from_str(&location) else {
        return not_found().map(Body::Bytes);
    };
    let mut reply = empty(Status::MOVED_PERMANENTLY);
    reply.headers_mut().insert(header::LOCATION, value);
    reply
}

fn resolve(root: &File, req: &Request<()>) -> Reply {
    let uri = req.uri();
    let raw = uri.path();
    let Ok(path) = percent_decode_str(raw).decode_utf8() else {
        return not_found().map(Body::Bytes);
    };
    if !valid_escapes(raw) || path.contains('\0') {
        return not_found().map(Body::Bytes);
    }
    if path.ends_with("/index.html") {
        return redirect(uri, "./".into());
    }
    // path.Clean on a rooted path discards .. at the root. Unlike http.Dir,
    // never follow an escaping link, even when resolving index.html. The
    // portable fallback disallows all symlinks. Never serve devices or FIFOs.
    let mut components = Vec::new();
    for component in path.split('/') {
        match component {
            "" | "." => (),
            ".." => {
                components.pop();
            }
            other => components.push(other),
        }
    }
    let mut name = components.join("/");
    let open = |name: &str| -> io::Result<(File, Metadata)> {
        let file = if name.is_empty() {
            root.try_clone()?
        } else {
            site::open(root, name)?
        };
        let info = file.metadata()?;
        Ok((file, info))
    };
    let (mut file, mut info) = match open(&name) {
        Ok(pair) => pair,
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            return error(Status::FORBIDDEN, "403 Forbidden\n");
        }
        Err(_) => return not_found().map(Body::Bytes),
    };
    let base = path
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or_default();
    if info.is_dir() {
        if !path.ends_with('/') {
            return redirect(uri, format!("{base}/"));
        }
        if !name.is_empty() {
            name.push('/');
        }
        name.push_str("index.html");
        if let Ok(index) = open(&name) {
            (file, info) = index;
        }
    } else if path.ends_with('/') {
        return redirect(uri, format!("../{base}"));
    }

    let modified = info
        .modified()
        .ok()
        .filter(|t| *t != UNIX_EPOCH)
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .filter(|t| t.as_secs() < 253_402_300_800)
        .map(|t| UNIX_EPOCH + Duration::from_secs(t.as_secs()));
    let mut reply = if info.is_dir() {
        if unchanged(req, modified) {
            return empty(Status::NOT_MODIFIED);
        }
        let Ok(list) = listing(&file) else {
            return error(Status::INTERNAL_SERVER_ERROR, "Error reading directory\n");
        };
        let mut reply = Response::new(Body::Bytes(list));
        reply.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        reply
    } else if info.is_file() {
        content(req, file, &name, info.len(), modified)
    } else {
        return not_found().map(Body::Bytes);
    };
    if let Some(time) = modified
        && reply.status() != Status::RANGE_NOT_SATISFIABLE
    {
        reply.headers_mut().insert(
            header::LAST_MODIFIED,
            httpdate::fmt_http_date(time).parse().unwrap(),
        );
    }
    reply
}

fn listing(file: &File) -> io::Result<Bytes> {
    let mut entries = Vec::new();
    for entry in Dir::read_from(file)? {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if matches!(name, b"." | b"..") {
            continue;
        }
        let kind = match entry.file_type() {
            FileType::Unknown => FileType::from_raw_mode(
                statat(file, entry.file_name(), AtFlags::SYMLINK_NOFOLLOW)?.st_mode,
            ),
            kind => kind,
        };
        entries.push((name.to_vec(), kind == FileType::Directory));
    }
    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let mut html =
        b"<!doctype html>\n<meta name=\"viewport\" content=\"width=device-width\">\n<pre>\n"
            .to_vec();
    const ESCAPE: &percent_encoding::AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'.')
        .remove(b'_')
        .remove(b'~')
        .remove(b'/')
        .remove(b'$')
        .remove(b'&')
        .remove(b'+')
        .remove(b',')
        .remove(b':')
        .remove(b';')
        .remove(b'=')
        .remove(b'@');
    for (mut name, dir) in entries {
        if dir {
            name.push(b'/');
        }
        html.extend_from_slice(b"<a href=\"");
        if name.contains(&b':') {
            html.extend_from_slice(b"./");
        }
        for part in percent_encode(&name, ESCAPE) {
            html.extend_from_slice(part.as_bytes());
        }
        html.extend_from_slice(b"\">");
        for byte in name {
            match byte {
                b'&' => html.extend_from_slice(b"&amp;"),
                b'\'' => html.extend_from_slice(b"&#39;"),
                b'"' => html.extend_from_slice(b"&#34;"),
                b'<' => html.extend_from_slice(b"&lt;"),
                b'>' => html.extend_from_slice(b"&gt;"),
                b => html.push(b),
            }
        }
        html.extend_from_slice(b"</a>\n");
    }
    html.extend_from_slice(b"</pre>\n");
    Ok(html.into())
}

fn date(req: &Request<()>, key: HeaderName) -> Option<SystemTime> {
    httpdate::parse_http_date(req.headers().get(key)?.to_str().ok()?).ok()
}

fn unchanged(req: &Request<()>, modified: Option<SystemTime>) -> bool {
    matches!(*req.method(), Method::GET | Method::HEAD)
        && modified
            .zip(date(req, header::IF_MODIFIED_SINCE))
            .is_some_and(|(m, t)| m <= t)
}

// FileServer sets no ETag: only a wildcard can match. Stop at invalid tags,
// and don't mistake a comma inside an opaque tag for a list separator.
fn wildcard(value: &HeaderValue) -> bool {
    let mut rest = value.as_bytes();
    loop {
        rest = rest.trim_ascii_start();
        match rest {
            [b'*', ..] => return true,
            [b',', tail @ ..] => rest = tail,
            [b'W', b'/', b'"', tag @ ..] | [b'"', tag @ ..] => {
                let Some(i) = tag.iter().position(|&b| b <= b' ' || b == 127 || b == b'"') else {
                    return false;
                };
                if tag[i] != b'"' {
                    return false;
                }
                rest = &tag[i + 1..];
            }
            _ => return false,
        }
    }
}

fn content(
    req: &Request<()>,
    file: File,
    name: &str,
    size: u64,
    modified: Option<SystemTime>,
) -> Reply {
    let get = |key: HeaderName| req.headers().get(key).filter(|v| !v.is_empty());
    let safe = matches!(*req.method(), Method::GET | Method::HEAD);
    if let Some(tags) = get(header::IF_MATCH) {
        if !wildcard(tags) {
            return empty(Status::PRECONDITION_FAILED);
        }
    } else if modified
        .zip(date(req, header::IF_UNMODIFIED_SINCE))
        .is_some_and(|(m, t)| m > t)
    {
        return empty(Status::PRECONDITION_FAILED);
    }
    if let Some(tags) = get(header::IF_NONE_MATCH) {
        if wildcard(tags) {
            return empty(if safe {
                Status::NOT_MODIFIED
            } else {
                Status::PRECONDITION_FAILED
            });
        }
    } else if unchanged(req, modified) {
        return empty(Status::NOT_MODIFIED);
    }
    let mut ranges = Vec::new();
    if let Some(value) = get(header::RANGE)
        && (!safe
            || get(header::IF_RANGE).is_none()
            || modified.is_some() && date(req, header::IF_RANGE) == modified)
    {
        ranges = match parse_ranges(value, size) {
            Ok(ranges) => ranges,
            Err(RangeError::Invalid) => {
                return error(Status::RANGE_NOT_SATISFIABLE, "invalid range\n");
            }
            Err(RangeError::NoOverlap) => {
                let mut reply = error(
                    Status::RANGE_NOT_SATISFIABLE,
                    "invalid range: failed to overlap\n",
                );
                reply.headers_mut().insert(
                    header::CONTENT_RANGE,
                    format!("bytes */{size}").parse().unwrap(),
                );
                return reply;
            }
        };
    }
    let mut reply = empty(if ranges.is_empty() {
        Status::OK
    } else {
        Status::PARTIAL_CONTENT
    });
    let headers = reply.headers_mut();
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    let mut kind = mime::file_type(name, &file);
    let describe = |r: &Range<u64>| format!("bytes {}-{}/{size}", r.start, i128::from(r.end) - 1);
    let mut parts = Vec::new();
    match ranges.len() {
        0 => parts.push(Part::Data(0..size)),
        1 => {
            headers.insert(header::CONTENT_RANGE, describe(&ranges[0]).parse().unwrap());
            parts.push(Part::Data(ranges.remove(0)));
        }
        _ => {
            let mut random = [0; 30];
            if getrandom::fill(&mut random).is_err() {
                return error(Status::INTERNAL_SERVER_ERROR, "500 Internal Server Error\n");
            }
            let boundary = data_encoding::HEXLOWER.encode(&random);
            for range in ranges {
                let crlf = if parts.is_empty() { "" } else { "\r\n" };
                parts.push(Part::Framing(
                    format!(
                        "{crlf}--{boundary}\r\nContent-Range: {}\r\nContent-Type: {kind}\r\n\r\n",
                        describe(&range)
                    )
                    .into(),
                ));
                parts.push(Part::Data(range));
            }
            parts.push(Part::Framing(format!("\r\n--{boundary}--\r\n").into()));
            kind = format!("multipart/byteranges; boundary={boundary}");
        }
    }
    let length: u64 = parts
        .iter()
        .map(|p| match p {
            Part::Data(r) => r.end - r.start,
            Part::Framing(b) => b.len() as u64,
        })
        .sum();
    headers.insert(header::CONTENT_LENGTH, length.into());
    headers.insert(header::CONTENT_TYPE, kind.parse().unwrap());
    *reply.body_mut() = Body::File(file, parts);
    reply
}

enum RangeError {
    NoOverlap,
    Invalid,
}

fn parse_ranges(value: &HeaderValue, size: u64) -> Result<Vec<Range<u64>>, RangeError> {
    use RangeError::Invalid;
    let raw = value
        .to_str()
        .map_err(|_| Invalid)?
        .strip_prefix("bytes=")
        .ok_or(Invalid)?;
    let mut ranges = Vec::new();
    if raw.matches(',').count() >= 200 {
        return Ok(ranges);
    }
    let number = |s: &str| {
        s.parse::<i64>()
            .ok()
            .and_then(|n| u64::try_from(n).ok())
            .ok_or(Invalid)
    };
    let mut skipped = false;
    let mut total = 0u64;
    for item in raw
        .split(',')
        .map(str::trim_ascii)
        .filter(|s| !s.is_empty())
    {
        let (start, end) = item.split_once('-').ok_or(Invalid)?;
        let (start, end) = (start.trim_ascii(), end.trim_ascii());
        let range = if start.is_empty() {
            if end.starts_with('-') {
                return Err(Invalid);
            }
            size.saturating_sub(number(end)?)..size
        } else {
            let start = number(start)?;
            if start >= size {
                skipped = true;
                continue;
            }
            let end = if end.is_empty() {
                size
            } else {
                (number(end)? + 1).min(size)
            };
            if end <= start {
                return Err(Invalid);
            }
            start..end
        };
        total = total.saturating_add(range.end - range.start);
        ranges.push(range);
    }
    if skipped && ranges.is_empty() && size != 0 {
        return Err(RangeError::NoOverlap);
    }
    if total > size {
        ranges.clear();
    }
    Ok(ranges)
}
