//! Streaming HTTP body decoding for resolver clients with a DNS message limit.

use super::{BodyBuffer, BodyLimit, BodySink, oversized};
use flate2::write::MultiGzDecoder;
use http::{HeaderMap, HeaderValue, Method, Response, header};
use http_body_util::BodyExt;
use hyper::body::{Body as HttpBody, Bytes};
use std::io::{self, Write};

pub fn redirect_location<B>(response: &Response<B>) -> Option<HeaderValue> {
    matches!(response.status().as_u16(), 301..=303 | 307 | 308)
        .then(|| response.headers().get(header::LOCATION))
        .flatten()
        .filter(|value| !value.is_empty())
        .cloned()
}

/// Read up to 2 KiB of a small or unknown-size redirect body so its socket
/// can be reused. Larger responses are simply closed.
pub async fn drain_redirect<B>(mut body: B)
where
    B: HttpBody<Data = Bytes> + Unpin,
{
    const LIMIT: u64 = 2048;
    if body.size_hint().exact().is_some_and(|size| size > LIMIT) {
        return;
    }
    let mut remaining = LIMIT;
    while let Some(Ok(frame)) = body.frame().await {
        if let Ok(data) = frame.into_data() {
            remaining = remaining.saturating_sub(data.len() as u64);
            if remaining == 0 {
                break;
            }
        }
    }
}

/// Match Go's automatic gzip negotiation on HTTP/2. Decode a response only
/// when the transport inserted the header; a caller-supplied value opts out.
pub fn request_gzip(method: &Method, headers: &mut HeaderMap) -> bool {
    if *method == Method::HEAD
        || headers.contains_key(header::RANGE)
        || headers.contains_key(header::ACCEPT_ENCODING)
    {
        return false;
    }
    headers.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
    true
}

pub struct Body {
    sink: BodySink,
    wire_bytes: usize,
    limit: usize,
}

impl Body {
    pub fn new(headers: &mut HeaderMap, requested_gzip: bool, limit: usize) -> Self {
        let buffer = BodyBuffer {
            bytes: Vec::new(),
            policy: BodyLimit::Reject(limit),
        };
        let sink = if requested_gzip
            && headers
                .get(header::CONTENT_ENCODING)
                .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"gzip"))
        {
            // The HTTP implementation still validates framing against the
            // wire headers. These headers no longer describe the decoded body.
            headers.remove(header::CONTENT_ENCODING);
            headers.remove(header::CONTENT_LENGTH);
            BodySink::Gzip(MultiGzDecoder::new(buffer))
        } else {
            BodySink::Plain(buffer)
        };
        Self {
            sink,
            wire_bytes: 0,
            limit,
        }
    }

    pub fn push(&mut self, data: &[u8]) -> io::Result<()> {
        self.wire_bytes = self.wire_bytes.saturating_add(data.len());
        if self.wire_bytes > self.limit {
            return Err(oversized(self.limit));
        }
        match &mut self.sink {
            BodySink::Plain(buffer) => buffer.write_all(data),
            BodySink::Gzip(decoder) => decoder.write_all(data),
        }
    }

    pub fn finish(self) -> io::Result<Vec<u8>> {
        match self.sink {
            BodySink::Plain(buffer) => Ok(buffer.bytes),
            BodySink::Gzip(decoder) => Ok(decoder.finish()?.bytes),
        }
    }
}

#[derive(Debug)]
pub enum BodyError {
    Read(io::Error),
    Decode(io::Error),
}

impl From<BodyError> for io::Error {
    fn from(error: BodyError) -> Self {
        match error {
            BodyError::Read(error) => error,
            BodyError::Decode(error) => error,
        }
    }
}

pub async fn read<B>(
    mut response: Response<B>,
    requested_gzip: bool,
    limit: usize,
) -> Result<Vec<u8>, BodyError>
where
    B: HttpBody<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let mut decoded = Body::new(response.headers_mut(), requested_gzip, limit);
    let mut incoming = response.into_body();
    while let Some(frame) = incoming.frame().await {
        if let Ok(data) = frame
            .map_err(|error| BodyError::Read(io::Error::other(error)))?
            .into_data()
        {
            decoded.push(&data).map_err(BodyError::Decode)?;
        }
    }
    decoded.finish().map_err(BodyError::Decode)
}
