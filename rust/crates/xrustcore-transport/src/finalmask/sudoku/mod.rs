//! Sudoku is an appearance transform, not authenticated encryption.
//! Classic uplink/UDP uses four permuted clues; packed TCP downlink
//! carries six bits per symbol and marks a partial group at write boundaries.

mod table;

use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use bytes::{Buf, BytesMut};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf},
    task::JoinHandle,
};

use super::{BoxStream, InvalidMask, StreamAddr, TransportError, proto::sudoku::Config};
use crate::AsyncStream;
use table::{Layout, Table};

pub(super) const MAX_WIRE: usize = 65_507;

/// Validated, reusable Sudoku plan. Datagram methods always start at table zero.
pub struct Sudoku {
    table: Table,
    layouts: Vec<Layout>,
    min: u32,
    max: u32,
}

impl Sudoku {
    pub fn new(c: Config) -> Result<Self, TransportError> {
        let ascii = match c.ascii.trim().to_ascii_lowercase().as_str() {
            "ascii" | "prefer_ascii" => true,
            "" | "entropy" | "prefer_entropy" => false,
            _ => return Err(InvalidMask("unknown Sudoku ASCII mode")),
        };
        let mut patterns = Vec::new();
        if ascii {
            patterns.push(String::new());
        } else {
            let raw = if c.custom_tables.is_empty() {
                std::slice::from_ref(&c.custom_table)
            } else {
                &c.custom_tables
            };
            for value in raw {
                let pattern = value.trim().replace(' ', "").to_ascii_lowercase();
                if !patterns.contains(&pattern) {
                    if patterns.len() >= 64 {
                        return Err(InvalidMask("too many Sudoku layouts"));
                    }
                    patterns.push(pattern);
                }
            }
        }
        let layouts = patterns
            .iter()
            .map(|p| Layout::new(ascii, p))
            .collect::<Result<_, _>>()?;
        let min = c.padding_min.min(100);
        Ok(Self {
            table: Table::new(&c.password),
            layouts,
            min,
            max: c.padding_max.clamp(min, 100),
        })
    }

    pub(super) fn wire_bound(&self, n: usize) -> usize {
        if self.max == 0 {
            n.saturating_mul(4)
        } else {
            n.saturating_mul(9).saturating_add(1)
        }
    }

    pub fn encode_datagram(&self, data: &[u8]) -> io::Result<Vec<u8>> {
        if data.len() > MAX_WIRE / 4 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let wire = Encoder::new(self, false).encode(self, data);
        if wire.len() > MAX_WIRE {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(wire)
    }

    pub fn decode_datagram(&self, wire: &[u8]) -> io::Result<Vec<u8>> {
        if wire.len() > MAX_WIRE {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut out = Vec::with_capacity(wire.len() / 4);
        let mut decoder = Decoder::default();
        decoder.push(self, wire, &mut out)?;
        decoder.finish()?;
        Ok(out)
    }

    pub(super) fn wrap(self: &Arc<Self>, stream: BoxStream, client: bool) -> io::Result<BoxStream> {
        let peer = stream.peer_addr()?;
        let local = stream.local_addr()?;
        let (reader, writer) = tokio::io::split(stream);
        Ok(Box::new(Stream {
            peer,
            local,
            reader,
            writer: Some(writer),
            drain: None,
            plan: self.clone(),
            encoder: Encoder::new(self, !client),
            decoder: Decoder {
                packed: client,
                ..Default::default()
            },
            pending: BytesMut::new(),
        }))
    }
}

struct Encoder {
    packed: bool,
    index: usize,
    chance: u32,
}

impl Encoder {
    fn new(plan: &Sudoku, packed: bool) -> Self {
        Self {
            packed,
            index: 0,
            chance: fastrand::u32(plan.min..=plan.max),
        }
    }

    fn pad(&self, layout: &Layout, out: &mut Vec<u8>) {
        if self.chance > 0 && fastrand::u32(..100) < self.chance {
            out.push(
                layout.padding[fastrand::usize(usize::from(self.packed)..layout.padding.len())],
            );
        }
    }

    fn encode(&mut self, plan: &Sudoku, data: &[u8]) -> Vec<u8> {
        if data.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(if self.packed { 2 } else { 4 } * data.len() + 8);
        let mut bits = 0u16;
        let mut count = 0;
        for &b in data {
            if self.packed {
                bits = (bits << 8) | u16::from(b);
                count += 8;
                while count >= 6 {
                    count -= 6;
                    self.group(plan, (bits >> count) as u8, &mut out);
                }
            } else {
                let layout = &plan.layouts[self.index];
                self.pad(layout, &mut out);
                for group in plan.table.encode(b) {
                    self.pad(layout, &mut out);
                    out.push(layout.encode[group as usize]);
                }
                self.index = (self.index + 1) % plan.layouts.len();
            }
        }
        if count > 0 {
            self.group(plan, (bits << (6 - count)) as u8, &mut out);
            out.push(plan.layouts[self.index].marker);
        }
        self.pad(&plan.layouts[self.index], &mut out);
        out
    }

    fn group(&mut self, plan: &Sudoku, group: u8, out: &mut Vec<u8>) {
        let layout = &plan.layouts[self.index];
        self.pad(layout, out);
        out.push(layout.encode[(group & 63) as usize]);
        self.index = (self.index + 1) % plan.layouts.len();
    }
}

#[derive(Default)]
struct Decoder {
    packed: bool,
    index: usize,
    hints: [u8; 4],
    count: usize,
    bits: u16,
}

impl Decoder {
    fn push(&mut self, plan: &Sudoku, data: &[u8], out: &mut impl Extend<u8>) -> io::Result<()> {
        for &b in data {
            let layout = &plan.layouts[self.index];
            let Some(group) = layout.decode[b as usize] else {
                if self.packed && b == layout.marker {
                    if !matches!(self.count, 2 | 4) || self.bits != 0 {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    self.count = 0;
                }
                continue;
            };
            if self.packed {
                self.bits = (self.bits << 6) | u16::from(group);
                self.count += 6;
                if self.count >= 8 {
                    self.count -= 8;
                    out.extend([(self.bits >> self.count) as u8]);
                    self.bits &= (1 << self.count) - 1;
                }
            } else {
                self.hints[self.count] = group;
                self.count += 1;
                if self.count < 4 {
                    continue;
                }
                self.count = 0;
                out.extend([plan
                    .table
                    .decode(self.hints)
                    .ok_or(io::ErrorKind::InvalidData)?]);
            }
            self.index = (self.index + 1) % plan.layouts.len();
        }
        Ok(())
    }

    fn finish(&self) -> io::Result<()> {
        if self.count != 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(())
    }
}

type Writer = WriteHalf<BoxStream>;

struct Stream {
    peer: Option<StreamAddr>,
    local: Option<StreamAddr>,
    reader: ReadHalf<BoxStream>,
    writer: Option<Writer>,
    drain: Option<JoinHandle<io::Result<Writer>>>,
    plan: Arc<Sudoku>,
    encoder: Encoder,
    decoder: Decoder,
    pending: BytesMut,
}

impl AsyncStream for Stream {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(self.peer.clone())
    }
    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        Ok(self.local.clone())
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut wire = [0; 8192];
        while this.pending.is_empty() {
            let mut buf = ReadBuf::new(&mut wire);
            ready!(Pin::new(&mut this.reader).poll_read(cx, &mut buf))?;
            if buf.filled().is_empty() {
                return Poll::Ready(this.decoder.finish());
            }
            if let Err(e) = this
                .decoder
                .push(&this.plan, buf.filled(), &mut this.pending)
            {
                this.pending.clear();
                return Poll::Ready(Err(e));
            }
        }
        let n = this.pending.len().min(out.remaining());
        out.put_slice(&this.pending[..n]);
        this.pending.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl Stream {
    fn writer(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<&mut Writer>> {
        if let Some(task) = &mut self.drain {
            let result = ready!(Pin::new(task).poll(cx));
            self.drain = None;
            self.writer = Some(result??);
        }
        Poll::Ready(
            self.writer
                .as_mut()
                .ok_or_else(|| io::ErrorKind::BrokenPipe.into()),
        )
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        if let Some(task) = self.drain.take() {
            task.abort();
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.writer(cx))?;
        let this = self.get_mut();
        let n = data.len().min(16 * 1024);
        let prior = this.encoder.index;
        let wire = this.encoder.encode(&this.plan, &data[..n]);
        let writer = this.writer.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
        let written = match Pin::new(writer).poll_write(cx, &wire) {
            Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
            Poll::Ready(Ok(len)) => len,
            other => {
                this.encoder.index = prior;
                return other;
            }
        };
        // A short write may cut a clue tuple. Finish that one block even if
        // the application switches to reading immediately.
        if written < wire.len() {
            let mut w = this.writer.take().ok_or(io::ErrorKind::BrokenPipe)?;
            this.drain = Some(tokio::spawn(async move {
                w.write_all(&wire[written..]).await?;
                Ok(w)
            }));
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(ready!(self.writer(cx))?).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(ready!(self.writer(cx))?).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn go_classic_and_packed_golden_every_split() {
        // Captured WrapConnClient and WrapConnServer writes from Go.
        let body = [0, 1, 2, 3, 7, 0x33, 0x55, 0x80, 0xfe, 0xff];
        for (config, classic, packed) in [
            (
                Config {
                    password: "sudoku-test".into(),
                    custom_tables: ["xpxvvpvv", "vxpvxvvp", "pxvvxvvp"]
                        .map(String::from)
                        .into(),
                    ..Default::default()
                },
                "e1f8b6efd87eed5bf8584dedf2fdada34e7c59ebef49dc7af9feb5aa6a5ecbdf6b5e68c8e1aeffed",
                "a04858a248c9bc6f5bb44efdff691f",
            ),
            (
                Config {
                    password: "sudoku-test".into(),
                    ascii: "ascii".into(),
                    ..Default::default()
                },
                "45796c774b60417d7d44665f6c4e67586f5b5d7059447b666a78415f73594d47735f667c504e4467",
                "4040444240705c735558437e0a703f",
            ),
            (
                Config::default(),
                "6d244a03656a4f092e690205094f6d232d644f06074c6a216c054a234c61270a6841076e06294847",
                "0000040200602c632528036e6f6080",
            ),
        ] {
            let plan = Sudoku::new(config.clone()).unwrap();
            let classic = bytes(classic);
            let packed = bytes(packed);
            assert_eq!(Encoder::new(&plan, true).encode(&plan, &body), packed);
            assert_eq!(plan.decode_datagram(&classic).unwrap(), body);
            let wrong = Sudoku::new(Config {
                password: "other".into(),
                ..config
            })
            .unwrap();
            assert_ne!(
                wrong.decode_datagram(&classic).ok().as_deref(),
                Some(body.as_slice())
            );
            for (packed, wire) in [(true, packed), (false, classic)] {
                for split in 0..=wire.len() {
                    let mut d = Decoder {
                        packed,
                        ..Default::default()
                    };
                    let mut got = Vec::new();
                    d.push(&plan, &wire[..split], &mut got).unwrap();
                    if split == wire.len() - 1 {
                        assert!(d.finish().is_err());
                    }
                    d.push(&plan, &wire[split..], &mut got).unwrap();
                    d.finish().unwrap();
                    assert_eq!(got, body);
                }
            }
        }
    }

    #[test]
    fn padding_extremes_layout_validation_and_arbitrary_inputs() {
        for pattern in ["xv", "vvvvvvvv", "xxxxxxxx", "xpvpvpvx", "øøøø"] {
            assert!(
                Sudoku::new(Config {
                    custom_table: pattern.into(),
                    ..Default::default()
                })
                .is_err()
            );
        }
        assert!(
            Sudoku::new(Config {
                ascii: "bad".into(),
                ..Default::default()
            })
            .is_err()
        );
        let plan = Sudoku::new(Config {
            ascii: " Prefer_Entropy ".into(),
            custom_tables: vec!["xpxvvpvv".into(), "XPX VVP VV".into(), "".into()],
            padding_min: u32::MAX,
            padding_max: 0,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(plan.layouts.len(), 2);
        let body: Vec<_> = (0..=255).collect();
        let wire = plan.encode_datagram(&body).unwrap();
        assert_eq!(wire.len(), body.len() * 9 + 1);
        assert_eq!(plan.decode_datagram(&wire).unwrap(), body);
        assert!(plan.encode_datagram(&[0; 8192]).is_err());
        assert!(plan.decode_datagram(&[0xff; 3]).is_err());
        assert!(plan.decode_datagram(&[0xff; 4]).is_err());
        let mut rng = fastrand::Rng::with_seed(4);
        for _ in 0..2048 {
            let mut wire = vec![0; rng.usize(0..257)];
            rng.fill(&mut wire);
            let _ = plan.decode_datagram(&wire);
            let mut d = Decoder {
                packed: true,
                ..Default::default()
            };
            let _ = d.push(&plan, &wire, &mut Vec::new());
        }
    }
}
