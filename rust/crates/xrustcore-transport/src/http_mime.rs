//! Go mime.TypeByExtension and net/http's 512-byte MIME sniff.

use std::{collections::HashMap, sync::LazyLock};

pub(crate) fn extension_type(name: &str) -> Option<&'static str> {
    #[derive(Default)]
    struct Types {
        exact: HashMap<String, String>,
        lower: HashMap<String, String>,
    }

    static TYPES: LazyLock<Types> = LazyLock::new(|| {
        let mut types = Types::default();
        let mut add = |ext: &str, kind: &str, overwrite: bool| {
            let media = kind.split(';').next().unwrap_or_default().trim();
            if !media.contains('/')
                || !media.bytes().all(|b| b.is_ascii_graphic())
                || !kind.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
            {
                return;
            }
            let value = if kind.starts_with("text/")
                && !kind.split(';').skip(1).any(|p| {
                    p.split_once('=')
                        .is_some_and(|(key, _)| key.trim().eq_ignore_ascii_case("charset"))
                }) {
                format!("{kind}; charset=utf-8")
            } else {
                kind.to_owned()
            };
            if overwrite || !types.exact.contains_key(ext) {
                types.exact.insert(ext.to_owned(), value.clone());
                types.lower.insert(ext.to_lowercase(), value);
            }
        };
        for (kind, extensions) in [
            ("application/postscript", "ai eps ps"),
            ("application/vnd.android.package-archive", "apk"),
            ("image/apng", "apng"),
            ("image/avif", "avif"),
            ("application/octet-stream", "bin com exe"),
            ("image/bmp", "bmp"),
            ("text/css", "css"),
            ("text/csv", "csv"),
            ("application/msword", "doc"),
            (
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                "docx",
            ),
            ("text/html", "ehtml htm html shtml"),
            ("message/rfc822", "eml"),
            ("audio/flac", "flac"),
            ("image/gif", "gif"),
            ("application/gzip", "gz"),
            ("image/vnd.microsoft.icon", "ico"),
            ("text/calendar", "ics"),
            ("image/jpeg", "jfif jpeg jpg pjp pjpeg"),
            ("text/javascript", "js mjs"),
            ("application/json", "json"),
            ("audio/mp4", "m4a"),
            ("audio/mpeg", "mp3"),
            ("video/mp4", "mp4"),
            ("audio/ogg", "oga ogg opus"),
            ("video/ogg", "ogv"),
            ("application/pdf", "pdf"),
            ("image/png", "png"),
            ("application/vnd.ms-powerpoint", "ppt"),
            (
                "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                "pptx",
            ),
            ("application/rdf+xml", "rdf"),
            ("application/rtf", "rtf"),
            ("image/svg+xml", "svg"),
            ("text/plain", "text txt"),
            ("image/tiff", "tif tiff"),
            ("text/vtt", "vtt"),
            ("application/wasm", "wasm"),
            ("audio/wav", "wav"),
            ("audio/webm", "weba"),
            ("video/webm", "webm"),
            ("image/webp", "webp"),
            ("text/xml", "xbl xml xsl"),
            ("image/x-xbitmap", "xbm"),
            ("application/xhtml+xml", "xht xhtml"),
            ("application/vnd.ms-excel", "xls"),
            (
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                "xlsx",
            ),
            ("application/zip", "zip"),
        ] {
            for ext in extensions.split_whitespace() {
                add(ext, kind, false);
            }
        }
        #[cfg(any(unix, windows))]
        load_system_types(add);
        types
    });

    let (_, ext) = name.rsplit_once('.')?;
    TYPES
        .exact
        .get(ext)
        .or_else(|| TYPES.lower.get(&ext.to_lowercase()))
        .map(String::as_str)
}

#[cfg(windows)]
fn load_system_types(mut add: impl FnMut(&str, &str, bool)) {
    use windows_registry::CLASSES_ROOT;

    let Ok(keys) = CLASSES_ROOT.keys() else {
        return;
    };
    for name in keys {
        if let Some(ext) = name.strip_prefix('.').filter(|ext| !ext.is_empty())
            && let Ok(key) = CLASSES_ROOT.open(&name)
            && let Ok(kind) = key.get_string("Content Type")
            && !(ext == "js" && matches!(kind.as_str(), "text/plain" | "text/plain; charset=utf-8"))
        {
            add(ext, &kind, true);
        }
    }
}

#[cfg(unix)]
fn load_system_types(mut add: impl FnMut(&str, &str, bool)) {
    use std::fs::read_to_string;

    for path in ["/usr/local/share/mime/globs2", "/usr/share/mime/globs2"] {
        let Ok(db) = read_to_string(path) else {
            continue;
        };
        for line in db.lines().filter(|l| !l.starts_with('#')) {
            let mut fields = line.split(':');
            if let (Some(weight), Some(kind), Some(pattern)) =
                (fields.next(), fields.next(), fields.next())
                && !weight.is_empty()
                && let Some(ext) = pattern.strip_prefix("*.")
                && !ext.is_empty()
                && !ext.contains(['?', '*', '['])
            {
                add(ext, kind, false);
            }
        }
        return;
    }
    for path in [
        "/etc/mime.types",
        "/etc/apache2/mime.types",
        "/etc/apache/mime.types",
        "/etc/httpd/conf/mime.types",
    ] {
        let Ok(db) = read_to_string(path) else {
            continue;
        };
        for line in db.lines() {
            let mut fields = line.split_whitespace().take_while(|s| !s.starts_with('#'));
            if let Some(kind) = fields.next() {
                for ext in fields {
                    add(ext, kind, true);
                }
            }
        }
    }
}

#[cfg(unix)]
pub(crate) fn file_type(name: &str, file: &std::fs::File) -> String {
    use std::io::Read;

    if let Some(value) = extension_type(name) {
        return value.to_owned();
    }
    let mut sample = Vec::with_capacity(512);
    let _ = file.take(512).read_to_end(&mut sample);
    sniff(&sample).into()
}

pub(crate) fn sniff(data: &[u8]) -> &'static str {
    let data = &data[..data.len().min(512)];
    let text = data.trim_ascii_start();
    for tag in [
        "<!DOCTYPE HTML",
        "<HTML",
        "<HEAD",
        "<SCRIPT",
        "<IFRAME",
        "<H1",
        "<DIV",
        "<FONT",
        "<TABLE",
        "<A",
        "<STYLE",
        "<TITLE",
        "<B",
        "<BODY",
        "<BR",
        "<P",
        "<!--",
    ] {
        if matches!(text.get(tag.len()), Some(b' ' | b'>'))
            && text[..tag.len()].eq_ignore_ascii_case(tag.as_bytes())
        {
            return "text/html; charset=utf-8";
        }
    }
    if text.starts_with(b"<?xml") {
        return "text/xml; charset=utf-8";
    }
    let plain = "text/plain; charset=utf-8";
    if data.len() >= 4 {
        if data.starts_with(b"\xfe\xff") {
            return "text/plain; charset=utf-16be";
        }
        if data.starts_with(b"\xff\xfe") {
            return "text/plain; charset=utf-16le";
        }
        if data.starts_with(b"\xef\xbb\xbf") {
            return plain;
        }
    }
    if data.starts_with(b"RIFF") && data.len() >= 12 {
        let sub = &data[8..];
        if sub.starts_with(b"WEBPVP") {
            return "image/webp";
        }
        if sub.starts_with(b"AVI ") {
            return "video/avi";
        }
        if sub.starts_with(b"WAVE") {
            return "audio/wave";
        }
    }
    if data.starts_with(b"FORM") && data.get(8..12) == Some(b"AIFF") {
        return "audio/aiff";
    }
    if data.get(4..8) == Some(b"ftyp") {
        let size = u32::from_be_bytes(data[..4].try_into().unwrap()) as usize;
        if size <= data.len()
            && size.is_multiple_of(4)
            && (8..size)
                .step_by(4)
                .any(|i| i != 12 && data[i..].starts_with(b"mp4"))
        {
            return "video/mp4";
        }
    }
    for (magic, kind) in [
        (b"%PDF-".as_slice(), "application/pdf"),
        (b"%!PS-Adobe-", "application/postscript"),
        (b"\0\0\x01\0", "image/x-icon"),
        (b"\0\0\x02\0", "image/x-icon"),
        (b"BM", "image/bmp"),
        (b"GIF87a", "image/gif"),
        (b"GIF89a", "image/gif"),
        (b"\x89PNG\r\n\x1a\n", "image/png"),
        (b"\xff\xd8\xff", "image/jpeg"),
        (b"ID3", "audio/mpeg"),
        (b"OggS\0", "application/ogg"),
        (b"MThd\0\0\0\x06", "audio/midi"),
        (b"\x1aE\xdf\xa3", "video/webm"),
    ] {
        if data.starts_with(magic) {
            return kind;
        }
    }
    if data.get(34..36) == Some(b"LP") {
        return "application/vnd.ms-fontobject";
    }
    for (magic, kind) in [
        (b"\0\x01\0\0".as_slice(), "font/ttf"),
        (b"OTTO", "font/otf"),
        (b"ttcf", "font/collection"),
        (b"wOFF", "font/woff"),
        (b"wOF2", "font/woff2"),
        (b"\x1f\x8b\x08", "application/x-gzip"),
        (b"PK\x03\x04", "application/zip"),
        (b"Rar!\x1a\x07\0", "application/x-rar-compressed"),
        (b"Rar!\x1a\x07\x01\0", "application/x-rar-compressed"),
        (b"\0asm", "application/wasm"),
    ] {
        if data.starts_with(magic) {
            return kind;
        }
    }
    if text
        .iter()
        .any(|b| matches!(b, 0..=8 | 11 | 14..=26 | 28..=31))
    {
        "application/octet-stream"
    } else {
        plain
    }
}
