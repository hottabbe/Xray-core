use std::io;

use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
};

use super::super::{
    Header, Headers, HttpError, MAX_CHUNK_LINE_LEN, MAX_HEADER_BYTES, MAX_HEADER_COUNT,
    headers::{encode_header, parse_header_line},
};
use crate::ProxyError;

pub(super) enum Framing {
    Unspecified,
    Length(u64),
    Chunked,
}

impl Framing {
    pub(super) fn is_empty(&self) -> bool {
        matches!(self, Self::Unspecified | Self::Length(0))
    }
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

pub(super) fn read_framing(headers: &Headers) -> Result<Framing, ProxyError> {
    let lengths = headers.get_all("Content-Length");
    let encodings = headers.get_all("Transfer-Encoding");
    if !lengths.is_empty() && !encodings.is_empty() {
        return Err(ProxyError::InvalidMessage("ambiguous HTTP body framing"));
    }
    if !encodings.is_empty() {
        let mut codings = Vec::new();
        for value in encodings {
            for coding in value.split(',') {
                let coding = coding.trim();
                if coding.is_empty() {
                    return Err(ProxyError::InvalidMessage("invalid HTTP Transfer-Encoding"));
                }
                codings.push(coding);
            }
        }
        return match codings.as_slice() {
            [coding] if coding.eq_ignore_ascii_case("chunked") => Ok(Framing::Chunked),
            _ => Err(ProxyError::Unsupported("transfer coding")),
        };
    }

    match lengths.as_slice() {
        [] => Ok(Framing::Unspecified),
        [length] if !length.is_empty() && length.bytes().all(|byte| byte.is_ascii_digit()) => {
            length
                .parse()
                .map(Framing::Length)
                .map_err(|_| ProxyError::InvalidMessage("HTTP Content-Length is out of range"))
        }
        _ => Err(ProxyError::InvalidMessage(
            "invalid or duplicate HTTP Content-Length",
        )),
    }
}

/// Streams a request body to the upstream connection.
pub(super) async fn copy_request_body(
    reader: &mut (impl AsyncBufRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    framing: &Framing,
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
        Framing::Chunked => relay_chunked(reader, writer, true, max_bytes).await,
    }
}

/// Streams a response body to the client connection.
///
/// With `forward_chunked = true` chunks and trailers are re-encoded with
/// canonical chunk framing (for an HTTP/1.1 keep-alive client). Otherwise a
/// chunked upstream body is decoded into a close-delimited body.
pub(super) async fn copy_response_body(
    reader: &mut (impl AsyncBufRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    framing: &Framing,
    forward_chunked: bool,
) -> Result<(), ProxyError> {
    match framing {
        Framing::Length(length) => copy_exact(reader, writer, *length)
            .await
            .map_err(RelayError::into_proxy)?,
        Framing::Chunked => relay_chunked(reader, writer, forward_chunked, None)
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
    forward_chunked: bool,
    max_bytes: Option<u64>,
) -> Result<(), RelayError> {
    let mut line = Vec::new();
    let mut total = 0u64;
    loop {
        read_line(reader, &mut line, MAX_CHUNK_LINE_LEN)
            .await
            .map_err(RelayError::Read)?;
        let size = parse_chunk_size(&line).map_err(RelayError::Read)?;
        if size == 0 {
            let trailers = read_trailers(reader, &mut line)
                .await
                .map_err(RelayError::Read)?;
            if forward_chunked {
                write_trailers(writer, &trailers)
                    .await
                    .map_err(RelayError::Write)?;
            }
            return Ok(());
        }
        if let Some(limit) = max_bytes {
            total = total.checked_add(size).ok_or(RelayError::TooLarge)?;
            if total > limit {
                return Err(RelayError::TooLarge);
            }
        }
        if forward_chunked {
            let header = format!("{size:x}\r\n");
            writer
                .write_all(header.as_bytes())
                .await
                .map_err(|error| RelayError::Write(ProxyError::Io(error)))?;
        }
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
        if forward_chunked {
            writer
                .write_all(b"\r\n")
                .await
                .map_err(|error| RelayError::Write(ProxyError::Io(error)))?;
        }
    }
}

fn parse_chunk_size(line: &[u8]) -> Result<u64, ProxyError> {
    let (digits, extension) = match line.iter().position(|&byte| byte == b';') {
        Some(index) => {
            let digits = line
                .get(..index)
                .ok_or(ProxyError::InvalidMessage("invalid HTTP chunk size"))?;
            let extension = line
                .get(index + 1..)
                .ok_or(ProxyError::InvalidMessage("invalid HTTP chunk size"))?;
            (digits, Some(extension))
        }
        None => (line, None),
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_hexdigit) {
        return Err(ProxyError::InvalidMessage("invalid HTTP chunk size"));
    }
    if let Some(extension) = extension
        && extension
            .iter()
            .any(|&byte| byte != b'\t' && (byte < 0x20 || byte == 0x7f))
    {
        return Err(ProxyError::InvalidMessage("invalid HTTP chunk extension"));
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
        let consumed = read_line(reader, line, MAX_HEADER_BYTES).await?;
        total = total
            .checked_add(consumed)
            .ok_or(HttpError::HeadersTooLarge)?;
        if total > MAX_HEADER_BYTES {
            return Err(HttpError::HeadersTooLarge.into());
        }
        if line.is_empty() {
            return Ok(trailers);
        }
        if trailers.len() >= MAX_HEADER_COUNT {
            return Err(HttpError::TooManyHeaders.into());
        }
        trailers.push(parse_header_line(line)?);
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
