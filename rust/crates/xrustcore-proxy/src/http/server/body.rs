use std::io;

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite};

use super::super::{Headers, MAX_HEADER_BYTES, MAX_HEADER_COUNT, headers::parse_header_line};
use crate::ProxyError;

pub(super) enum Framing {
    Unspecified,
    Length(u64),
    Chunked,
}

pub(super) fn read_framing(headers: &Headers) -> Result<Framing, ProxyError> {
    let lengths = headers.get_all("Content-Length");
    let encodings = headers.get_all("Transfer-Encoding");
    if !lengths.is_empty() && !encodings.is_empty() {
        return Err(ProxyError::InvalidMessage("ambiguous HTTP body framing"));
    }
    match encodings.as_slice() {
        [] => {}
        [encoding] if encoding.eq_ignore_ascii_case("chunked") => return Ok(Framing::Chunked),
        _ => return Err(ProxyError::Unsupported("transfer coding")),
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

pub(super) async fn copy_exact(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    length: u64,
) -> io::Result<()> {
    let copied = tokio::io::copy(&mut reader.take(length), writer).await?;
    if copied != length {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated HTTP body",
        ));
    }
    Ok(())
}

// Decode chunked upstream bodies before sending a close-delimited response.
// Chunk data is streamed; only the chunk-size and trailer lines are buffered.
pub(super) async fn copy_chunked(
    reader: &mut (impl AsyncBufRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
) -> Result<(), ProxyError> {
    const MAX_CHUNK_LINE: u64 = 8192;
    let mut line = Vec::new();
    loop {
        let size = read_line(reader, &mut line, MAX_CHUNK_LINE).await?;
        let digits = size.split(|&byte| byte == b';').next().unwrap_or_default();
        if digits.is_empty() || !digits.iter().all(u8::is_ascii_hexdigit) {
            return Err(ProxyError::InvalidMessage("invalid HTTP chunk size"));
        }
        let digits = std::str::from_utf8(digits)
            .map_err(|_| ProxyError::InvalidMessage("invalid HTTP chunk size"))?;
        let length = u64::from_str_radix(digits, 16)
            .map_err(|_| ProxyError::InvalidMessage("HTTP chunk size is out of range"))?;
        if length == 0 {
            break;
        }
        copy_exact(reader, writer, length).await?;
        let mut crlf = [0; 2];
        reader.read_exact(&mut crlf).await?;
        if crlf != *b"\r\n" {
            return Err(ProxyError::InvalidMessage("missing HTTP chunk delimiter"));
        }
    }

    let mut trailers = reader.take(MAX_HEADER_BYTES as u64);
    for _ in 0..=MAX_HEADER_COUNT {
        let trailer = read_line(&mut trailers, &mut line, MAX_HEADER_BYTES as u64).await?;
        if trailer.is_empty() {
            return Ok(());
        }
        parse_header_line(trailer)?;
    }
    Err(ProxyError::InvalidMessage("too many HTTP trailers"))
}

async fn read_line<'a>(
    reader: &mut (impl AsyncBufRead + Unpin),
    line: &'a mut Vec<u8>,
    limit: u64,
) -> Result<&'a [u8], ProxyError> {
    line.clear();
    reader.take(limit).read_until(b'\n', line).await?;
    line.strip_suffix(b"\r\n").ok_or(ProxyError::InvalidMessage(
        "truncated or oversized HTTP chunk line",
    ))
}
