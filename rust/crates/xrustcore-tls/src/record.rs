//! RFC 8446 §5 and RFC 5246 §6.2.3.3. Never read ahead across key changes.

use ring::aead;
use rustls::{ProtocolVersion, crypto::cipher::make_tls12_aad};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, ReadBuf};

use crate::{Error, Result, crypto::Traffic};

pub(crate) const CCS: u8 = 20;
pub(crate) const ALERT: u8 = 21;
pub(crate) const HANDSHAKE: u8 = 22;
pub(crate) const APP: u8 = 23;
pub(crate) const DUMMY_CCS: &[u8] = &[CCS, 3, 3, 0, 1, 1];
pub(crate) const MAX_PLAIN: usize = 1 << 14;
pub(crate) const BAD_MAC: &str = "bad TLS record MAC";
pub(crate) const INVALID_ALERT: &str = "invalid TLS alert";
const HEADER: usize = 5;
const TAG: usize = 16;
const MAX_CIPHER: usize = MAX_PLAIN + 1 + TAG;
pub(crate) const MIN_WIRE: usize = HEADER + 1 + TAG;

pub(crate) fn plain_handshake(data: &[u8]) -> Result<Vec<u8>> {
    if data.is_empty() || data.len() > MAX_PLAIN {
        return Err(Error::Protocol("invalid plaintext record length"));
    }
    let mut out = vec![HANDSHAKE, 3, 3];
    out.extend((data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    Ok(out)
}

/// Append one record, allowing a flight to be written in one syscall.
pub(crate) fn seal(tx: &mut Traffic, kind: u8, data: &[u8], out: &mut Vec<u8>) -> Result<()> {
    if data.len() > MAX_PLAIN {
        return Err(Error::Protocol("TLS record overflow"));
    }
    if tx.is_tls12() {
        let seq = tx.sequence();
        let explicit = tx.explicit_len();
        let aad = make_tls12_aad(seq, kind.into(), ProtocolVersion::TLSv1_2, data.len());
        let (key, nonce) = tx.next()?;
        out.extend([kind, 3, 3]);
        out.extend(((explicit + data.len() + TAG) as u16).to_be_bytes());
        if explicit != 0 {
            out.extend(seq.to_be_bytes());
        }
        let start = out.len();
        out.extend_from_slice(data);
        let tag = key
            .seal_in_place_separate_tag(nonce, aead::Aad::from(aad), &mut out[start..])
            .map_err(|_| Error::Protocol("TLS record encryption failed"))?;
        out.extend_from_slice(tag.as_ref());
        return Ok(());
    }
    seal_tls13(tx, kind, data, 0, out)
}

/// Reproduce one complete Target record, header and tag included. Padding
/// follows the inner type, so the authenticated application payload is empty.
pub(crate) fn empty(tx: &mut Traffic, wire: usize, out: &mut Vec<u8>) -> Result<()> {
    padded(tx, APP, &[], wire, out)
}

/// Match a Target wire length without including padding in the transcript.
/// Check the budget before consuming the traffic sequence number.
pub(crate) fn padded(
    tx: &mut Traffic,
    kind: u8,
    data: &[u8],
    wire: usize,
    out: &mut Vec<u8>,
) -> Result<()> {
    if tx.is_tls12() || wire > MIN_WIRE + MAX_PLAIN {
        return Err(Error::Protocol("invalid REALITY record length"));
    }
    let padding = wire
        .checked_sub(MIN_WIRE + data.len())
        .ok_or(Error::Protocol("REALITY Target record too short"))?;
    seal_tls13(tx, kind, data, padding, out)
}

fn seal_tls13(
    tx: &mut Traffic,
    kind: u8,
    data: &[u8],
    padding: usize,
    out: &mut Vec<u8>,
) -> Result<()> {
    let (key, nonce) = tx.next()?;
    let [hi, lo] = ((data.len() + 1 + padding + TAG) as u16).to_be_bytes();
    let header = [APP, 3, 3, hi, lo];
    out.reserve(MIN_WIRE + data.len() + padding);
    out.extend(header);
    let start = out.len();
    out.extend_from_slice(data);
    out.push(kind);
    out.resize(out.len() + padding, 0);
    let tag = key
        .seal_in_place_separate_tag(nonce, aead::Aad::from(header), &mut out[start..])
        .map_err(|_| Error::Protocol("TLS record encryption failed"))?;
    out.extend_from_slice(tag.as_ref());
    Ok(())
}

#[derive(Default)]
pub(crate) struct Incoming {
    header: [u8; HEADER],
    pub(crate) payload: Vec<u8>,
    header_read: usize,
    body_read: usize,
}

fn fill<S: AsyncRead + Unpin>(
    io: &mut S,
    cx: &mut Context<'_>,
    dst: &mut [u8],
    offset: &mut usize,
) -> Poll<Result<()>> {
    while *offset < dst.len() {
        let mut buf = ReadBuf::new(&mut dst[*offset..]);
        ready!(Pin::new(&mut *io).poll_read(cx, &mut buf))?;
        if buf.filled().is_empty() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "TLS connection ended without close_notify",
            )
            .into()));
        }
        *offset += buf.filled().len();
    }
    Poll::Ready(Ok(()))
}

impl Incoming {
    pub(crate) fn at_boundary(&self) -> bool {
        self.header_read == 0 && self.body_read == 0
    }

    pub(crate) fn poll_record<S: AsyncRead + Unpin>(
        &mut self,
        io: &mut S,
        cx: &mut Context<'_>,
        rx: Option<&mut Traffic>,
        allow_ccs: bool,
    ) -> Poll<Result<u8>> {
        if self.header_read != HEADER {
            ready!(fill(io, cx, &mut self.header, &mut self.header_read))?;
            let [kind, major, minor, hi, lo] = self.header;
            let size = usize::from(u16::from_be_bytes([hi, lo]));
            let valid = match (kind, rx.as_deref()) {
                (APP | HANDSHAKE | ALERT, Some(keys)) if keys.is_tls12() => {
                    let overhead = TAG + keys.explicit_len();
                    (overhead..=MAX_PLAIN + overhead).contains(&size)
                }
                (CCS, _) => allow_ccs && size == 1,
                (APP, Some(_)) => (TAG + 1..=MAX_CIPHER).contains(&size),
                (HANDSHAKE | ALERT, None) => (1..=MAX_PLAIN).contains(&size),
                _ => false,
            };
            if !valid || [major, minor] != [3, 3] {
                return Poll::Ready(Err(Error::Protocol("invalid TLS record header")));
            }
            self.payload.resize(size, 0);
        }
        ready!(fill(io, cx, &mut self.payload, &mut self.body_read))?;
        self.header_read = 0;
        self.body_read = 0;
        Poll::Ready(self.decode(rx))
    }

    fn decode(&mut self, rx: Option<&mut Traffic>) -> Result<u8> {
        if self.header[0] == CCS {
            return if self.payload == [1] {
                Ok(CCS)
            } else {
                Err(Error::Protocol("invalid compatibility CCS"))
            };
        }
        let kind = match rx {
            Some(keys) if keys.is_tls12() => {
                let n = keys.explicit_len();
                let size = self.payload.len() - n - TAG;
                let aad = make_tls12_aad(
                    keys.sequence(),
                    self.header[0].into(),
                    ProtocolVersion::TLSv1_2,
                    size,
                );
                let (key, nonce) = keys.next_with_explicit(&self.payload[..n])?;
                key.open_within(nonce, aead::Aad::from(aad), &mut self.payload, n..)
                    .map_err(|_| Error::Protocol(BAD_MAC))?;
                self.payload.truncate(size);
                self.header[0]
            }
            Some(keys) => {
                let (key, nonce) = keys.next()?;
                let inner = key
                    .open_in_place(nonce, aead::Aad::from(self.header), &mut self.payload)
                    .map_err(|_| Error::Protocol(BAD_MAC))?;
                // REALITY also uses padded, empty application records.
                let end = inner
                    .iter()
                    .rposition(|&b| b != 0)
                    .ok_or(Error::Protocol("missing inner content type"))?;
                let kind = inner[end];
                self.payload.truncate(end);
                kind
            }
            None => self.header[0],
        };
        match kind {
            ALERT => match self.payload.as_slice() {
                [1 | 2, code] => Err(Error::Alert(*code)),
                _ => Err(Error::Protocol(INVALID_ALERT)),
            },
            APP => Ok(APP),
            HANDSHAKE if !self.payload.is_empty() => Ok(HANDSHAKE),
            _ => Err(Error::Protocol("unexpected TLS content type")),
        }
    }
}
