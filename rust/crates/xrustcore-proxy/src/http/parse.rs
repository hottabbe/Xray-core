use super::headers::{Headers, parse_header_line};
use super::{HttpError, MAX_HEADER_BYTES, MAX_HEADER_COUNT};

/// Reads one CRLF-terminated line starting at `start`, bounded by
/// `max_content` bytes (excluding CRLF).
pub(crate) fn read_line(
    input: &[u8],
    start: usize,
    max_content: usize,
    too_long: HttpError,
) -> Result<(&[u8], usize), HttpError> {
    let mut index = start;
    while index < input.len() {
        let content_len = index - start;
        match input[index] {
            b'\r' => {
                if content_len > max_content {
                    return Err(too_long);
                }
                let next = input.get(index + 1).ok_or(HttpError::Truncated)?;
                if *next != b'\n' {
                    return Err(HttpError::InvalidLineEnding);
                }
                let line = input.get(start..index).ok_or(HttpError::Truncated)?;
                return Ok((line, index + 2));
            }
            b'\n' => return Err(HttpError::InvalidLineEnding),
            _ => {
                if content_len >= max_content {
                    return Err(too_long);
                }
                index += 1;
            }
        }
    }
    Err(HttpError::Truncated)
}

pub(crate) fn parse_headers(input: &[u8], start: usize) -> Result<(Headers, usize), HttpError> {
    let headers_start = start;
    let mut position = start;
    let mut headers = Headers::new();
    let mut count = 0usize;
    loop {
        let used = position
            .checked_sub(headers_start)
            .ok_or(HttpError::Truncated)?;
        if used > MAX_HEADER_BYTES {
            return Err(HttpError::HeadersTooLarge);
        }
        let remaining = MAX_HEADER_BYTES - used;
        if remaining < 2 {
            return Err(HttpError::HeadersTooLarge);
        }
        let max_content = remaining - 2;
        let (line, next) = read_line(input, position, max_content, HttpError::HeadersTooLarge)?;
        let next_used = next
            .checked_sub(headers_start)
            .ok_or(HttpError::Truncated)?;
        if next_used > MAX_HEADER_BYTES {
            return Err(HttpError::HeadersTooLarge);
        }
        position = next;
        if line.is_empty() {
            return Ok((headers, position));
        }
        if count >= MAX_HEADER_COUNT {
            return Err(HttpError::TooManyHeaders);
        }
        count += 1;
        let header = parse_header_line(line)?;
        headers.append(header.name, header.value);
    }
}
