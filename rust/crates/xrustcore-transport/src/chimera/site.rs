//! Cover responses. Resolve files beneath an open directory capability on Unix
//! and under the canonical root on other platforms.

use std::{fs::File, io, sync::Arc};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode as Status, header};
use percent_encoding::percent_decode_str;
use tokio::sync::Semaphore;

use super::{ChimeraConfig, connection::Outgoing, headers::valid_escapes};
use crate::TransportError;

pub(super) type Reply = Response<Outgoing>;

mod content;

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
type Root = File;
#[cfg(not(unix))]
type Root = std::path::PathBuf;

#[cfg(unix)]
pub(crate) fn directory(path: String) -> Option<Arc<Root>> {
    use rustix::fs::{Mode, OFlags, open};
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    open(path, flags, Mode::empty())
        .ok()
        .map(|fd| Arc::new(fd.into()))
}

#[cfg(unix)]
fn open_named(root: &Root, relative: &str) -> io::Result<(File, String)> {
    let file = open(root, relative)?;
    // Go resolves the symlink before choosing the extension. Read the
    // name from the open descriptor, never perform another file lookup.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsRawFd;
        if let Ok(path) = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
            && let Some(name) = path.file_name().and_then(|name| name.to_str())
        {
            return Ok((file, name.to_owned()));
        }
    }
    Ok((file, basename(relative)))
}

fn basename(relative: &str) -> String {
    relative.rsplit('/').next().unwrap_or_default().to_owned()
}

#[cfg(unix)]
pub(crate) fn open(root: &Root, relative: &str) -> io::Result<File> {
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
fn directory(path: String) -> Option<Arc<Root>> {
    let root = std::fs::canonicalize(path).ok()?;
    root.is_dir().then(|| Arc::new(root))
}

#[cfg(not(unix))]
fn open_named(root: &Root, relative: &str) -> io::Result<(File, String)> {
    use std::path::{Component, Path};

    let mut path = root.clone();
    for part in relative.split('/') {
        // Check each component in isolation so that a drive-relative path
        // cannot reset the prefix. Also reject alternate data streams.
        if part.contains([':', '\\', '\0'])
            || part.ends_with(['.', ' '])
            || !matches!(
                Path::new(part).components().next(),
                Some(Component::Normal(_))
            )
        {
            return Err(io::ErrorKind::NotFound.into());
        }
        path.push(part);
    }
    let path = path.canonicalize()?;
    if !path.starts_with(root) {
        return Err(io::ErrorKind::NotFound.into());
    }
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .map_or_else(|| basename(relative), str::to_owned);
    // Windows needs FILE_FLAG_BACKUP_SEMANTICS to open directories for
    // the same metadata lookup that is used for regular files.
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        options.custom_flags(FILE_FLAG_BACKUP_SEMANTICS);
    }
    Ok((options.open(path)?, name))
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
    error(Status::NOT_FOUND, head, "404 page not found\n")
}

fn error(status: Status, head: bool, message: &'static str) -> Reply {
    let mut r = fixed(status, head, "text/plain; charset=utf-8", message);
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

pub(super) struct Site {
    cfg: Arc<ChimeraConfig>,
    root: Option<Arc<Root>>,
    lookups: Arc<Semaphore>,
}

impl Site {
    pub(super) async fn new(cfg: Arc<ChimeraConfig>) -> Result<Self, TransportError> {
        let root = if cfg.web_root.is_empty() || cfg.redirect.is_some() {
            None
        } else {
            let path = cfg.web_root.clone();
            tokio::task::spawn_blocking(move || directory(path)).await?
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
                if let Ok((file, actual_name)) = open_named(&root, &name) {
                    if !head && method != Method::GET {
                        return nginx(Status::METHOD_NOT_ALLOWED, head);
                    }
                    let file = if file.metadata().is_ok_and(|m| m.is_dir()) {
                        name.push('/');
                        name.push_str(&cfg.index);
                        open_named(&root, &name).ok()
                    } else {
                        Some((file, actual_name))
                    };
                    if let Some(reply) = file.and_then(|(file, actual)| {
                        content::file_reply(file, &actual, head, false, &headers)
                    }) {
                        return reply;
                    }
                }
            }
            open_named(&root, &cfg.not_found)
                .ok()
                .and_then(|(file, actual)| content::file_reply(file, &actual, head, true, &headers))
                .unwrap_or_else(|| not_found(head))
        })
        .await
        .unwrap_or_else(|_| not_found(head))
    }
}
