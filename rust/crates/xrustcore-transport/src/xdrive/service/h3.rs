use std::{io, sync::Arc, time::Duration};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use h3::{client, error::Code};
use http::{Method, Request, Response, StatusCode, Version, header::CONTENT_LENGTH};
use tokio::time::timeout;

use super::{Driver, MAX_ERROR, Result, TIMEOUT, invalid_data};
use crate::{MemoryStreamConfig, TransportError, quic};

pub(in crate::xdrive) fn setup(
    memory: &MemoryStreamConfig,
    keep_alive: i64,
) -> Result<quic::Setup> {
    if memory
        .quic_params
        .as_ref()
        .is_some_and(|q| !matches!(q.congestion.as_str(), "" | "bbr" | "reno"))
    {
        return Err(TransportError::InvalidConfig(
            "XDrive HTTP/3 congestion must be bbr or reno",
        ));
    }
    // Use the ordinary H3 QUIC profile, with normal connection IDs and
    // support for a fronted UDP socket. XHTTP's Chrome profile is not used.
    quic::Setup::parse(
        memory,
        quic::Profile::Masque {
            keep_alive: (keep_alive > 0).then(|| Duration::from_secs(keep_alive as u64)),
            connection_id_len: None,
        },
    )
}

#[derive(Clone)]
pub(super) struct Channel {
    sender: client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    conn: quinn::Connection,
    _driver: Arc<Driver>,
}

impl Channel {
    pub(super) async fn open(conn: quinn::Connection) -> Result<Self> {
        let (mut driver, sender) = client::builder()
            .send_grease(false)
            .max_field_section_size(super::MAX_HEADER as u64)
            .build(h3_quinn::Connection::new(conn.clone()))
            .await?;
        let task = tokio::spawn(async move {
            let _ = driver.wait_idle().await;
        });
        Ok(Self {
            sender,
            conn,
            _driver: Arc::new(Driver(task)),
        })
    }

    pub(super) fn is_closed(&self) -> bool {
        self.conn.close_reason().is_some()
    }

    pub(super) async fn exchange(
        &mut self,
        req: Request<Bytes>,
        limit: usize,
    ) -> Result<(Response<Bytes>, Option<io::Error>)> {
        let (mut parts, mut data) = req.into_parts();
        let head = parts.method == Method::HEAD;
        parts.version = Version::HTTP_3;
        if !data.is_empty() {
            parts.headers.insert(CONTENT_LENGTH, data.len().into());
        }
        let mut stream = timeout(
            TIMEOUT,
            self.sender.send_request(Request::from_parts(parts, ())),
        )
        .await
        .map_err(|_| TransportError::TimedOut(TIMEOUT))??;
        let upload = async {
            while !data.is_empty() {
                let chunk = data.split_to(data.len().min(16 << 10));
                timeout(TIMEOUT, stream.send_data(chunk))
                    .await
                    .map_err(|_| TransportError::TimedOut(TIMEOUT))??;
            }
            timeout(TIMEOUT, stream.finish())
                .await
                .map_err(|_| TransportError::TimedOut(TIMEOUT))??;
            Ok::<_, TransportError>(())
        };
        if let Err(err) = upload.await {
            stream.stop_stream(Code::H3_REQUEST_CANCELLED);
            stream.stop_sending(Code::H3_REQUEST_CANCELLED);
            return Err(err);
        }
        let (parts, _) = timeout(TIMEOUT, stream.recv_response())
            .await
            .map_err(|_| TransportError::TimedOut(TIMEOUT))??
            .into_parts();
        let limit = if parts.status.is_success() {
            limit
        } else {
            MAX_ERROR
        };
        let expected = if head
            || matches!(
                parts.status,
                StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED
            ) {
            Some(0)
        } else {
            let mut lengths = parts.headers.get_all(CONTENT_LENGTH).iter();
            lengths
                .next()
                .map(|value| {
                    value
                        .to_str()
                        .ok()
                        .and_then(|s| s.parse::<usize>().ok())
                        .filter(|_| lengths.next().is_none())
                        .ok_or_else(|| invalid_data("invalid XDrive HTTP/3 content length"))
                })
                .transpose()?
        };
        if expected.is_some_and(|n| n > limit) {
            stream.stop_sending(Code::H3_REQUEST_CANCELLED);
            return Err(invalid_data("oversized XDrive HTTP response"));
        }
        let mut bytes = BytesMut::new();
        let error = loop {
            let chunk = match timeout(TIMEOUT, stream.recv_data()).await {
                Ok(Ok(Some(chunk))) => chunk,
                Ok(Ok(None)) => {
                    break expected
                        .filter(|&n| n != bytes.len())
                        .map(|_| io::Error::from(io::ErrorKind::UnexpectedEof));
                }
                Ok(Err(err)) => break Some(io::Error::other(err)),
                Err(_) => {
                    break Some(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "XDrive HTTP/3 body stalled",
                    ));
                }
            };
            if chunk.remaining() > limit - bytes.len()
                || expected.is_some_and(|n| chunk.remaining() > n - bytes.len())
            {
                stream.stop_sending(Code::H3_REQUEST_CANCELLED);
                return Err(invalid_data("oversized XDrive HTTP response"));
            }
            bytes.put(chunk);
        };
        if error.is_some() {
            stream.stop_sending(Code::H3_REQUEST_CANCELLED);
        }
        Ok((Response::from_parts(parts, bytes.freeze()), error))
    }
}
