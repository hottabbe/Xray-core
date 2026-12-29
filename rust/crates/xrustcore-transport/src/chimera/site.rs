//! Cover responses. Keep an open directory capability, not a string prefix
//! checked before a second, potentially racy filesystem lookup.

use std::{
    fs::File,
    io::{self, Seek, SeekFrom},
    path::Path,
    sync::Arc,
    time::UNIX_EPOCH,
};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode as Status, header};
use percent_encoding::percent_decode_str;
use tokio::sync::Semaphore;

use super::{ChimeraConfig, connection::Outgoing, headers::valid_escapes};
use crate::TransportError;

pub(super) type Reply = Response<Outgoing>;

pub(crate) fn path(raw: &str) -> Option<String> {
    if !valid_escapes(raw) {
        return None;
    }
    let path = percent_decode_str(raw).decode_utf8().ok()?;
    if path.contains(['\0', '\\']) {
        return None;
    }
    let mut depth = 0usize;
    for part in path.split('/') {
        match part {
            "" | "." => (),
            ".." => depth = depth.checked_sub(1)?,
            _ => depth += 1,
        }
    }
    Some(path.into_owned())
}

pub(crate) fn relative(path: &str, index: &str) -> String {
    let mut parts = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => (),
            ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    if parts.is_empty() || path.ends_with('/') {
        parts.push(index);
    }
    parts.join("/")
}

#[cfg(unix)]
pub(crate) fn directory(path: String) -> Option<Arc<File>> {
    use rustix::fs::{Mode, OFlags, open};
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    open(path, flags, Mode::empty())
        .ok()
        .map(|fd| Arc::new(fd.into()))
}

#[cfg(unix)]
pub(crate) fn open(root: &File, relative: &str) -> io::Result<File> {
    use rustix::fs::{Mode, OFlags, openat};
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use rustix::fs::{ResolveFlags, openat2};
        match openat2(
            root,
            relative,
            flags,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS,
        ) {
            Ok(fd) => return Ok(fd.into()),
            Err(rustix::io::Errno::NOSYS | rustix::io::Errno::PERM) => (),
            Err(e) => return Err(e.into()),
        }
    }
    // Older kernels and other Unix systems: reject all symlinks, including
    // intermediate components. Never fall back to canonicalize + open.
    let mut dir = root.try_clone()?;
    let mut parts = relative.split('/').peekable();
    while let Some(part) = parts.next() {
        if matches!(part, "" | "." | "..") {
            return Err(io::ErrorKind::NotFound.into());
        }
        let mut flags = flags | OFlags::NOFOLLOW;
        if parts.peek().is_some() {
            flags |= OFlags::DIRECTORY;
        }
        dir = openat(&dir, part, flags, Mode::empty())?.into();
    }
    Ok(dir)
}

#[cfg(not(unix))]
pub(crate) fn open(_: &File, _: &str) -> io::Result<File> {
    Err(io::ErrorKind::Unsupported.into())
}

pub(crate) fn mime(path: &str) -> &'static str {
    let ext = Path::new(path)
        .extension()
        .and_then(|v| v.to_str())
        .unwrap_or_default();
    match ext.to_ascii_lowercase().as_str() {
        "html" | "htm" => "text/html",
        "css" => "text/css",
        "js" | "mjs" => "text/javascript",
        "txt" => "text/plain",
        "xml" => "application/xml",
        "json" | "map" => "application/json",
        "pdf" => "application/pdf",
        "wasm" => "application/wasm",
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "svg" => "image/svg+xml",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "ico" => "image/vnd.microsoft.icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "mp4" => "video/mp4",
        "mp3" => "audio/mpeg",
        "zip" => "application/zip",
        "gz" => "application/gzip",
        _ => "application/octet-stream",
    }
}

fn fixed(status: Status, head: bool, content: &'static str, data: impl Into<Bytes>) -> Reply {
    let data = data.into();
    let size = data.len();
    let mut result = Response::new(Outgoing::Fixed(if head { Bytes::new() } else { data }));
    *result.status_mut() = status;
    result
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content));
    result
        .headers_mut()
        .insert(header::CONTENT_LENGTH, size.into());
    result
}

pub(super) fn not_found(head: bool) -> Reply {
    let mut r = fixed(
        Status::NOT_FOUND,
        head,
        "text/plain; charset=utf-8",
        "404 page not found\n",
    );
    r.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    r
}

pub(super) fn nginx(status: Status, head: bool) -> Reply {
    let title = match status {
        Status::FOUND => "302 Found",
        Status::METHOD_NOT_ALLOWED => "405 Not Allowed",
        _ => "400 Bad Request",
    };
    fixed(
        status,
        head,
        "text/html",
        format!(
            "<html>\r\n<head><title>{title}</title></head>\r\n<body>\r\n<center><h1>{title}</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
        ),
    )
}

fn range(value: &str, size: u64) -> Option<(u64, u64)> {
    let (a, b) = value.strip_prefix("bytes=")?.split_once('-')?;
    let (start, end) = if a.is_empty() {
        (size.saturating_sub(b.parse().ok()?), size)
    } else {
        let end = if b.is_empty() {
            size
        } else {
            size.min(b.parse::<u64>().ok()?.saturating_add(1))
        };
        (a.parse().ok()?, end)
    };
    (start < end).then_some((start, end))
}

fn file_reply(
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
    let mut length = size;
    let mut r = Response::new(Outgoing::Fixed(Bytes::new()));
    if missing {
        *r.status_mut() = Status::NOT_FOUND;
    } else {
        let modified = info.modified().ok()?;
        let secs = modified.duration_since(UNIX_EPOCH).ok()?.as_secs();
        if secs >= 253_402_300_800 {
            return None;
        }
        let tag = format!("\"{secs:x}-{size:x}\"");
        let date = httpdate::fmt_http_date(modified);
        r.headers_mut()
            .insert(header::ETAG, HeaderValue::from_str(&tag).ok()?);
        let get = |key| headers.get(key)?.to_str().ok();
        let unmodified = if let Some(tags) = get(header::IF_NONE_MATCH) {
            tags.split(',')
                .map(str::trim)
                .any(|s| s == "*" || s.strip_prefix("W/").unwrap_or(s) == tag)
        } else {
            get(header::IF_MODIFIED_SINCE)
                .and_then(|s| httpdate::parse_http_date(s).ok())
                .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                .is_some_and(|age| age.as_secs() >= secs)
        };
        if unmodified {
            *r.status_mut() = Status::NOT_MODIFIED;
            return Some(r);
        }
        r.headers_mut()
            .insert(header::LAST_MODIFIED, HeaderValue::from_str(&date).ok()?);
        r.headers_mut()
            .insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        if let Some(value) = get(header::RANGE)
            && get(header::IF_RANGE).is_none_or(|s| s == tag || s == date)
            && !value.contains(',')
        {
            let Some((start, end)) = range(value, size) else {
                let mut err = fixed(
                    Status::RANGE_NOT_SATISFIABLE,
                    head,
                    "text/plain; charset=utf-8",
                    "invalid range\n",
                );
                err.headers_mut().insert(
                    header::CONTENT_RANGE,
                    HeaderValue::from_str(&format!("bytes */{size}")).ok()?,
                );
                return Some(err);
            };
            *r.status_mut() = Status::PARTIAL_CONTENT;
            length = end - start;
            file.seek(SeekFrom::Start(start)).ok()?;
            let value = format!("bytes {start}-{}/{size}", end - 1);
            r.headers_mut()
                .insert(header::CONTENT_RANGE, HeaderValue::from_str(&value).ok()?);
        }
    }
    r.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(mime(name)));
    r.headers_mut()
        .insert(header::CONTENT_LENGTH, length.into());
    if !head {
        *r.body_mut() = Outgoing::file(file, length);
    }
    Some(r)
}

pub(super) struct Site {
    cfg: Arc<ChimeraConfig>,
    root: Option<Arc<File>>,
    lookups: Arc<Semaphore>,
}

impl Site {
    pub(super) async fn new(cfg: Arc<ChimeraConfig>) -> Result<Self, TransportError> {
        let root = if cfg.web_root.is_empty() || cfg.redirect.is_some() {
            None
        } else {
            #[cfg(not(unix))]
            return Err(TransportError::UnsupportedSetting(
                "chimera webRoot requires a directory capability",
            ));
            #[cfg(unix)]
            {
                let path = cfg.web_root.clone();
                tokio::task::spawn_blocking(move || directory(path)).await?
            }
        };
        Ok(Self {
            cfg,
            root,
            lookups: Arc::new(Semaphore::new(64)),
        })
    }

    pub(super) async fn fallback(
        &self,
        method: Method,
        path: Option<String>,
        headers: HeaderMap,
    ) -> Reply {
        let head = method == Method::HEAD;
        if let Some(url) = &self.cfg.redirect {
            let mut r = nginx(Status::FOUND, head);
            r.headers_mut().insert(header::LOCATION, url.clone());
            return r;
        }
        let Some(root) = self.root.clone() else {
            return not_found(head);
        };
        // A dropped request cannot cancel an already queued blocking lookup.
        // Keep the permit in that task until it actually finishes.
        let Ok(permit) = self.lookups.clone().try_acquire_owned() else {
            let mut r = Response::new(Outgoing::Fixed(Bytes::new()));
            *r.status_mut() = Status::SERVICE_UNAVAILABLE;
            return r;
        };
        let cfg = self.cfg.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            if let Some(path) = path {
                let mut name = relative(&path, &cfg.index);
                if let Ok(file) = open(&root, &name) {
                    if !head && method != Method::GET {
                        return nginx(Status::METHOD_NOT_ALLOWED, head);
                    }
                    let file = if file.metadata().is_ok_and(|m| m.is_dir()) {
                        name.push('/');
                        name.push_str(&cfg.index);
                        open(&root, &name).ok()
                    } else {
                        Some(file)
                    };
                    if let Some(reply) =
                        file.and_then(|f| file_reply(f, &name, head, false, &headers))
                    {
                        return reply;
                    }
                }
            }
            open(&root, &cfg.not_found)
                .ok()
                .and_then(|file| file_reply(file, &cfg.not_found, head, true, &headers))
                .unwrap_or_else(|| not_found(head))
        })
        .await
        .unwrap_or_else(|_| not_found(head))
    }
}
