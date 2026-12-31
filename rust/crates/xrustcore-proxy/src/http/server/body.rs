use std::io;

use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
};

use super::super::{
    Header, Headers, HttpError, HttpVersion, MAX_CHUNK_LINE_LEN, MAX_HEADER_COUNT,
    headers::{encode_header, is_token, parse_header_line},
};
use crate::ProxyError;

#[derive(Clone, Copy)]
pub(super) enum Framing {
    Unspecified,
    Length(u64),
    Chunked,
}

pub(super) enum RelayError {
    TooLarge,
    Read(ProxyError),
    Write(ProxyError),
}

impl RelayError {
    pub(super) fn into_proxy(self) -> ProxyError {
        match self {
            Self::TooLarge => ProxyError::InvalidMessage("HTTP body exceeds configured limit"),
            Self::Read(error) | Self::Write(error) => error,
        }
    }
}

pub(super) fn read_framing(
    headers: &Headers,
    version: HttpVersion,
) -> Result<(Framing, Option<u64>), ProxyError> {
    let lengths = headers.get_all("Content-Length");
    let length =
        match lengths.as_slice() {
            [] => None,
            [length, rest @ ..]
                if !length.is_empty()
                    && length.bytes().all(|byte| byte.is_ascii_digit())
                    && rest.iter().all(|other| other == length) =>
            {
                Some(length.parse::<i64>().map_err(|_| {
                    ProxyError::InvalidMessage("HTTP Content-Length is out of range")
                })? as u64)
            }
            _ => {
                return Err(ProxyError::InvalidMessage(
                    "invalid or conflicting HTTP Content-Length",
                ));
            }
        };
    if version == HttpVersion::Http11 {
        match headers.get_all("Transfer-Encoding").as_slice() {
            [] => {}
            [coding] if coding.eq_ignore_ascii_case("chunked") => {
                // net/http validates Content-Length first, then lets the sole
                // chunked coding take precedence and removes the length.
                return Ok((Framing::Chunked, length));
            }
            _ => return Err(ProxyError::Unsupported("transfer coding")),
        }
    }
    Ok((length.map_or(Framing::Unspecified, Framing::Length), length))
}

pub(super) fn trailer_names(headers: &Headers, framing: Framing) -> Result<String, ProxyError> {
    if !matches!(framing, Framing::Chunked) {
        return Ok(String::new());
    }
    let mut names = Vec::new();
    for value in headers.get_all("Trailer") {
        for name in value
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
        {
            let name = super::canonical_name(name);
            if !is_token(&name)
                || matches!(
                    name.as_str(),
                    "Content-Length" | "Transfer-Encoding" | "Trailer"
                )
            {
                return Err(ProxyError::InvalidMessage("invalid HTTP trailer name"));
            }
            names.push(name);
        }
    }
    names.sort_unstable();
    names.dedup();
    Ok(names.join(","))
}

/// Streams a request body to the upstream connection.
pub(super) async fn copy_request_body(
    reader: &mut (impl AsyncBufRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    framing: &Framing,
    declared_trailers: bool,
    max_bytes: Option<u64>,
) -> Result<(), RelayError> {
    match framing {
        Framing::Unspecified => Ok(()),
        Framing::Length(length) => {
            if max_bytes.is_some_and(|limit| *length > limit) {
                return Err(RelayError::TooLarge);
            }
            copy_exact(reader, writer, *length).await
        }
        Framing::Chunked => relay_chunked(reader, writer, declared_trailers, max_bytes).await,
    }
}

/// Streams a response body to the client connection.
///
pub(super) async fn copy_response_body(
    reader: &mut (impl AsyncBufRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    framing: &Framing,
    declared_trailers: bool,
) -> Result<(), ProxyError> {
    match framing {
        Framing::Length(length) => copy_exact(reader, writer, *length)
            .await
            .map_err(RelayError::into_proxy)?,
        Framing::Chunked => relay_chunked(reader, writer, declared_trailers, None)
            .await
            .map_err(RelayError::into_proxy)?,
        Framing::Unspecified => {
            tokio::io::copy(reader, writer).await?;
        }
    }
    writer.flush().await?;
    Ok(())
}

async fn copy_exact(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    mut length: u64,
) -> Result<(), RelayError> {
    const BUFFER_SIZE: usize = 8 * 1024;
    let mut buffer = [0u8; BUFFER_SIZE];
    while length > 0 {
        let want = usize::try_from(length.min(BUFFER_SIZE as u64)).unwrap_or(BUFFER_SIZE);
        let read = reader
            .read(&mut buffer[..want])
            .await
            .map_err(|error| RelayError::Read(ProxyError::Io(error)))?;
        if read == 0 {
            return Err(RelayError::Read(ProxyError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated HTTP body",
            ))));
        }
        writer
            .write_all(&buffer[..read])
            .await
            .map_err(|error| RelayError::Write(ProxyError::Io(error)))?;
        length -= read as u64;
    }
    Ok(())
}

async fn relay_chunked(
    reader: &mut (impl AsyncBufRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    declared_trailers: bool,
    max_bytes: Option<u64>,
) -> Result<(), RelayError> {
    let mut line = Vec::new();
    let mut total = 0u64;
    let mut excess = 0u64;
    loop {
        // net/http's internal chunk reader caps the line below 4096 bytes,
        // and bounds accumulated framing overhead relative to body size.
        let line_bytes = read_line(reader, &mut line, MAX_CHUNK_LINE_LEN)
            .await
            .map_err(RelayError::Read)?;
        let size = parse_chunk_size(&line).map_err(RelayError::Read)?;
        excess = (excess + line_bytes as u64 + 2)
            .saturating_sub(size.saturating_mul(2).saturating_add(16));
        if excess > 16 * 1024 {
            return Err(RelayError::Read(ProxyError::InvalidMessage(
                "excessive HTTP chunk overhead",
            )));
        }
        if size == 0 {
            let trailers = read_trailers(reader, &mut line)
                .await
                .map_err(RelayError::Read)?;
            // transferWriter captures the Trailer map before reading the body.
            // A Trailer declaration is needed for that map to exist.
            write_trailers(writer, if declared_trailers { &trailers } else { &[] })
                .await
                .map_err(RelayError::Write)?;
            return Ok(());
        }
        if let Some(limit) = max_bytes {
            total = total.checked_add(size).ok_or(RelayError::TooLarge)?;
            if total > limit {
                return Err(RelayError::TooLarge);
            }
        }
        let header = format!("{size:x}\r\n");
        writer
            .write_all(header.as_bytes())
            .await
            .map_err(|error| RelayError::Write(ProxyError::Io(error)))?;
        copy_exact(reader, writer, size).await?;
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .await
            .map_err(|error| RelayError::Read(ProxyError::Io(error)))?;
        if crlf != *b"\r\n" {
            return Err(RelayError::Read(ProxyError::InvalidMessage(
                "missing HTTP chunk delimiter",
            )));
        }
        writer
            .write_all(b"\r\n")
            .await
            .map_err(|error| RelayError::Write(ProxyError::Io(error)))?;
    }
}

fn parse_chunk_size(line: &[u8]) -> Result<u64, ProxyError> {
    if line.contains(&b'\r') {
        return Err(ProxyError::InvalidMessage("invalid HTTP chunk delimiter"));
    }
    let end = line
        .iter()
        .rposition(|byte| !matches!(byte, b' ' | b'\t'))
        .map_or(0, |end| end + 1);
    let line = &line[..end];
    let digits = line.split(|&byte| byte == b';').next().unwrap_or_default();
    if digits.is_empty() || digits.len() > 16 || !digits.iter().all(u8::is_ascii_hexdigit) {
        return Err(ProxyError::InvalidMessage("invalid HTTP chunk size"));
    }
    let digits = std::str::from_utf8(digits)
        .map_err(|_| ProxyError::InvalidMessage("invalid HTTP chunk size"))?;
    u64::from_str_radix(digits, 16)
        .map_err(|_| ProxyError::InvalidMessage("HTTP chunk size is out of range"))
}

async fn read_trailers(
    reader: &mut (impl AsyncBufRead + Unpin),
    line: &mut Vec<u8>,
) -> Result<Vec<Header>, ProxyError> {
    let mut trailers = Vec::new();
    let mut total = 0usize;
    loop {
        let consumed = read_line(reader, line, 8192).await?;
        total = total
            .checked_add(consumed)
            .ok_or(HttpError::HeadersTooLarge)?;
        if total > 8192 {
            return Err(HttpError::HeadersTooLarge.into());
        }
        if line.is_empty() {
            trailers.sort_by(|first: &Header, second| first.name.cmp(&second.name));
            return Ok(trailers);
        }
        if trailers.len() >= MAX_HEADER_COUNT {
            return Err(HttpError::TooManyHeaders.into());
        }
        let mut header = parse_header_line(line)?;
        header.name = super::canonical_name(&header.name);
        trailers.push(header);
    }
}

async fn write_trailers(
    writer: &mut (impl AsyncWrite + Unpin),
    trailers: &[Header],
) -> Result<(), ProxyError> {
    writer.write_all(b"0\r\n").await?;
    for trailer in trailers {
        let mut encoded = Vec::new();
        encode_header(trailer, &mut encoded)?;
        writer.write_all(&encoded).await?;
    }
    writer.write_all(b"\r\n").await?;
    Ok(())
}

async fn read_line(
    reader: &mut (impl AsyncBufRead + Unpin),
    line: &mut Vec<u8>,
    limit: usize,
) -> Result<usize, ProxyError> {
    let max_wire = limit
        .checked_add(2)
        .ok_or(ProxyError::InvalidMessage("HTTP line too long"))?;
    line.clear();
    let read = {
        let mut limited = reader.take(max_wire as u64);
        limited.read_until(b'\n', line).await?
    };
    if read == 0 {
        return Err(HttpError::Truncated.into());
    }
    if !line.ends_with(b"\r\n") {
        return Err(ProxyError::InvalidMessage(
            "truncated or oversized HTTP line",
        ));
    }
    let content_len = line.len().saturating_sub(2);
    if content_len > limit {
        return Err(ProxyError::InvalidMessage("HTTP line too long"));
    }
    line.truncate(content_len);
    Ok(read)
}
