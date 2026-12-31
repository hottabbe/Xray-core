use std::{io, sync::Arc, time::Duration};

use bytes::{Buf, Bytes};
use h3::{client, error::Code};
use http::{Method, Request, Response, StatusCode, Version, header::CONTENT_LENGTH};
use tokio::time::timeout;

use super::{Driver, Rescue, Result, TIMEOUT, invalid_data, wait};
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

pub(super) struct Body {
    stream: client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    remaining: Result<Option<usize>>,
    sent: bool,
    end_of_data: bool,
    eof: bool,
}

impl Drop for Body {
    fn drop(&mut self) {
        if !self.sent {
            self.stream.stop_stream(Code::H3_REQUEST_CANCELLED);
        }
        if !self.eof {
            self.stream.stop_sending(Code::H3_REQUEST_CANCELLED);
        }
    }
}

impl Body {
    pub(super) async fn chunk(&mut self) -> Result<Option<Bytes>> {
        if self.remaining.is_err() {
            return std::mem::replace(&mut self.remaining, Ok(None)).map(|_| None);
        }
        let remaining = self.remaining.as_mut().unwrap();
        if !self.end_of_data {
            if let Some(mut chunk) = self.stream.recv_data().await? {
                let len = chunk.remaining();
                if let Some(n) = remaining {
                    *n = n
                        .checked_sub(len)
                        .ok_or_else(|| invalid_data("oversized XDrive HTTP response"))?;
                }
                return Ok(Some(chunk.copy_to_bytes(len)));
            }
            self.end_of_data = true;
        }
        self.stream.recv_trailers().await?;
        self.eof = true;
        if remaining.is_some_and(|n| n != 0) {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        Ok(None)
    }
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
        rescue: Option<Rescue<'_>>,
    ) -> Result<Response<Body>> {
        let (mut parts, mut data) = req.into_parts();
        let head = parts.method == Method::HEAD;
        parts.version = Version::HTTP_3;
        if !data.is_empty() {
            parts.headers.insert(CONTENT_LENGTH, data.len().into());
        }
        let stream = wait(
            rescue,
            self.sender.send_request(Request::from_parts(parts, ())),
        )
        .await??;
        let mut body = Body {
            stream,
            remaining: Ok(None),
            sent: false,
            end_of_data: false,
            eof: false,
        };
        while !data.is_empty() {
            let chunk = data.split_to(data.len().min(16 << 10));
            timeout(TIMEOUT, body.stream.send_data(chunk))
                .await
                .map_err(|_| TransportError::TimedOut(TIMEOUT))??;
        }
        wait(rescue, body.stream.finish()).await??;
        body.sent = true;
        let parts = loop {
            let (parts, ()) = wait(rescue, body.stream.recv_response())
                .await??
                .into_parts();
            if !parts.status.is_informational() {
                break parts;
            }
        };
        body.remaining = if head
            || matches!(
                parts.status,
                StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED
            ) {
            Ok(Some(0))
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
                .transpose()
        };
        Ok(Response::from_parts(parts, body))
    }
}
