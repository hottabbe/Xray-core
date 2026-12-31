use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use xrustcore_transport::{
    AsyncStream, StreamAddr,
    tls::{TlsInfo, direct::Handoff},
};
use zeroize::Zeroizing;

use super::{
    CipherSuite, EncryptionError, Mode, Result,
    crypto::{Aead, MAX_NONCE, Mask, Secret, TAG},
    tickets::Resumption,
};

const HEADER: usize = 5;
const MAX_WRITE: usize = 8192;
const MAX_CIPHERTEXT: usize = 16384 + 256;

pub(super) fn header_len(header: &[u8]) -> Result<usize> {
    if let [23, 3, 3, hi, lo] = header {
        let length = usize::from(u16::from_be_bytes([*hi, *lo]));
        if (TAG + 1..=MAX_CIPHERTEXT).contains(&length) {
            return Ok(length);
        }
    }
    Err(EncryptionError::Invalid("record header"))
}

pub(super) struct Direction {
    aead: Aead,
    mask: Option<Mask>,
}

/// `random` leaves Go's XorConn *below* CommonConn. After Vision drops
/// CommonConn the same CTR cursor masks only inner TLS record headers,
/// including headers split across arbitrary reads or partial writes.
#[derive(Default)]
struct Direct {
    header: [u8; HEADER],
    filled: usize,
    skip: usize,
}

impl Direct {
    fn apply(&mut self, mask: &mut Mask, mut bytes: &mut [u8], writing: bool) -> Result<()> {
        while !bytes.is_empty() {
            let skip = self.skip.min(bytes.len());
            self.skip -= skip;
            bytes = &mut bytes[skip..];
            let n = (HEADER - self.filled).min(bytes.len());
            let (part, rest) = bytes.split_at_mut(n);
            if !writing {
                mask.apply(part)?;
            }
            self.header[self.filled..self.filled + n].copy_from_slice(part);
            if writing {
                mask.apply(part)?;
            }
            self.filled += n;
            if self.filled == HEADER {
                // XorConn ignores DecodeHeader errors: only 17 03 03
                // establishes a body skip. No allocation uses this length.
                if let [23, 3, 3, hi, lo] = self.header {
                    self.skip = usize::from(u16::from_be_bytes([hi, lo]));
                }
                self.filled = 0;
            }
            bytes = rest;
        }
        Ok(())
    }
}

impl Direction {
    pub(super) fn new(aead: Aead, mode: Mode, key: &[u8; 96], iv: &[u8; 16]) -> Self {
        Self {
            aead,
            mask: (mode == Mode::Random).then(|| Mask::new(key, iv)),
        }
    }

    fn apply_mask(&mut self, header: &mut [u8]) -> Result<()> {
        if let Some(mask) = &mut self.mask {
            mask.apply(header)?;
        }
        Ok(())
    }

    fn encode(&mut self, plain: &[u8], key: &[u8; 96], out: &mut Vec<u8>) -> Result<()> {
        let at = out.len(); // skip any unmasked 0-RTT prefix
        let [hi, lo] = ((plain.len() + TAG) as u16).to_be_bytes();
        out.extend_from_slice(&[23, 3, 3, hi, lo]);
        out.extend_from_slice(plain);
        out.resize(out.len() + TAG, 0);
        let wire = &mut out[at..];
        let rekey = self.aead.nonce == MAX_NONCE;
        let (header, data) = wire.split_at_mut(HEADER);
        self.aead.seal(data, header, None)?;
        if rekey {
            self.aead = Aead::new(self.aead.suite(), wire, key);
        }
        self.apply_mask(&mut wire[..HEADER])
    }

    fn open(&mut self, wire: &mut [u8], key: &[u8; 96]) -> Result<()> {
        // Rekey context includes the unmasked header, ciphertext and tag.
        let next = (self.aead.nonce == MAX_NONCE).then(|| Aead::new(self.aead.suite(), wire, key));
        let (header, data) = wire.split_at_mut(HEADER);
        self.aead.open(data, header, None)?;
        if let Some(next) = next {
            self.aead = next;
        }
        Ok(())
    }
}

pub(super) enum FirstRead {
    Records(Direction),
    Padding(Direction, usize),
    ServerRandom(Resumption),
}

pub(super) struct Traffic {
    pub key: Secret<96>,
    pub tx: Direction,
    pub rx: FirstRead,
    pub resumed: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Stage {
    Random,
    Padding,
    Header,
    Ciphertext,
    Plaintext,
    Failed,
}

/// Bidirectional VLESS record stream. Until a Vision Direct handoff reads
/// expose only authenticated plaintext.
/// Writes buffer at most one record plus a handshake prefix; call `flush` at
/// request boundaries. `shutdown` drains that record and half-closes the writer.
pub struct EncryptedStream<S> {
    io: S,
    key: Secret<96>,
    resumed: bool,
    tx: Direction,
    direct_tx: Option<Direct>,
    prewrite: Vec<u8>,
    output: Vec<u8>,
    sent: usize,
    closed: bool,
    rx: Option<Direction>,
    direct_rx: Option<Direct>,
    retry: Option<Resumption>,
    stage: Stage,
    input: Zeroizing<Vec<u8>>,
    pos: usize,
}

impl<S> EncryptedStream<S> {
    pub(super) fn new(io: S, traffic: Traffic, prewrite: Vec<u8>) -> Self {
        let (rx, retry, stage, length) = match traffic.rx {
            FirstRead::ServerRandom(ticket) => (None, Some(ticket), Stage::Random, 16),
            FirstRead::Padding(rx, len) => (Some(rx), None, Stage::Padding, len),
            FirstRead::Records(rx) => (Some(rx), None, Stage::Header, HEADER),
        };
        Self {
            io,
            key: traffic.key,
            resumed: traffic.resumed,
            tx: traffic.tx,
            direct_tx: None,
            prewrite,
            output: Vec::new(),
            sent: 0,
            closed: false,
            rx,
            direct_rx: None,
            retry,
            stage,
            input: Zeroizing::new(vec![0; length]),
            pos: 0,
        }
    }

    pub fn get_ref(&self) -> &S {
        &self.io
    }

    /// True for the ticket path. On the client this does not imply server acceptance.
    pub fn is_resumed(&self) -> bool {
        self.resumed
    }

    pub fn cipher_suite(&self) -> CipherSuite {
        self.tx.aead.suite()
    }

    pub(super) async fn finish_padding(&mut self) -> Result<()>
    where
        S: AsyncRead + Unpin,
    {
        if self.stage == Stage::Padding {
            self.io.read_exact(&mut self.input).await?;
            self.advance()?;
        }
        Ok(())
    }

    // The synchronous codec has already received the complete server flight.
    pub(super) fn consume_prefix(&mut self, prefix: &[u8]) -> Result<()> {
        if self.input.len() != prefix.len() {
            return Err(EncryptionError::Invalid("server hello length"));
        }
        self.input.copy_from_slice(prefix);
        self.advance()
    }

    fn read_header(&mut self) {
        self.stage = Stage::Header;
        self.input.resize(HEADER, 0);
        self.pos = 0;
    }

    fn advance(&mut self) -> Result<()> {
        if self.stage == Stage::Random {
            let iv: &[u8; 16] = self
                .input
                .as_slice()
                .try_into()
                .map_err(|_| EncryptionError::Invalid("server random"))?;
            let aead = Aead::new(self.cipher_suite(), iv, &*self.key);
            let mask = self.tx.mask.as_ref().map(|_| Mask::new(&*self.key, iv));
            self.rx = Some(Direction { aead, mask });
            self.read_header();
            return Ok(());
        }
        let rx = self
            .rx
            .as_mut()
            .ok_or(EncryptionError::Invalid("missing receive key"))?;
        match self.stage {
            Stage::Padding => {
                // 1-RTT: Go defers the server padding body until first read.
                rx.aead.open(&mut self.input, &[], None)?;
                self.read_header();
            }
            Stage::Header => {
                // Apply the CTR cursor only once, after all five bytes arrive.
                rx.apply_mask(&mut self.input)?;
                let length = match (header_len(&self.input), self.retry.take()) {
                    (Err(_), Some(ticket)) => {
                        ticket.invalidate();
                        return Err(EncryptionError::NewHandshake);
                    }
                    (result, _) => result?,
                };
                self.input.resize(HEADER + length, 0);
                self.stage = Stage::Ciphertext;
            }
            Stage::Ciphertext => {
                rx.open(&mut self.input, &self.key)?;
                let end = self.input.len() - TAG;
                self.input.truncate(end);
                self.pos = HEADER;
                self.stage = Stage::Plaintext;
            }
            _ => return Err(EncryptionError::Invalid("invalid read state")),
        }
        Ok(())
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for EncryptedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if Handoff::Read.take() && this.direct_rx.is_none() {
            if this.stage != Stage::Plaintext && !(this.stage == Stage::Header && this.pos == 0) {
                this.stage = Stage::Failed;
                return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
            }
            this.direct_rx = Some(Direct::default());
        }
        loop {
            if this.stage == Stage::Failed {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::InvalidData)));
            }
            if this.stage == Stage::Plaintext {
                let count = dst.remaining().min(this.input.len() - this.pos);
                dst.put_slice(&this.input[this.pos..this.pos + count]);
                this.pos += count;
                if this.pos == this.input.len() {
                    this.read_header();
                }
                return Poll::Ready(Ok(()));
            }
            if let Some(direct) = &mut this.direct_rx {
                let before = dst.filled().len();
                ready!(Pin::new(&mut this.io).poll_read(cx, dst))?;
                if let Some(mask) = this.rx.as_mut().and_then(|rx| rx.mask.as_mut())
                    && let Err(error) = direct.apply(mask, &mut dst.filled_mut()[before..], false)
                {
                    dst.set_filled(before);
                    this.stage = Stage::Failed;
                    return Poll::Ready(Err(error.into()));
                }
                return Poll::Ready(Ok(()));
            }
            while this.pos < this.input.len() {
                let mut buf = ReadBuf::new(&mut this.input[this.pos..]);
                ready!(Pin::new(&mut this.io).poll_read(cx, &mut buf))?;
                let n = buf.filled().len();
                if n == 0 {
                    if this.pos == 0 && this.stage == Stage::Header {
                        return Poll::Ready(Ok(()));
                    }
                    this.stage = Stage::Failed;
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof)));
                }
                this.pos += n;
            }
            if let Err(error) = this.advance() {
                this.stage = Stage::Failed;
                return Poll::Ready(Err(error.into()));
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> EncryptedStream<S> {
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.sent < self.output.len() {
            let n = ready!(Pin::new(&mut self.io).poll_write(cx, &self.output[self.sent..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
            }
            self.sent += n;
        }
        self.sent = 0;
        self.output.clear();
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for EncryptedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        src: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if src.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.closed {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        ready!(this.drain(cx))?;
        let count = src.len().min(MAX_WRITE);
        let result = if let Some(direct) = &mut this.direct_tx {
            let Some(mask) = &mut this.tx.mask else {
                return Pin::new(&mut this.io).poll_write(cx, src);
            };
            this.output.extend_from_slice(&src[..count]);
            direct.apply(mask, &mut this.output, true)
        } else {
            if !this.prewrite.is_empty() {
                this.output = std::mem::take(&mut this.prewrite);
            }
            this.tx.encode(&src[..count], &this.key, &mut this.output)
        };
        if let Err(error) = result {
            this.output.clear();
            this.closed = true;
            return Poll::Ready(Err(error.into()));
        }
        // Once accepted, never return Pending for the caller's slice: the next
        // poll may present different data after a cancelled write.
        if let Poll::Ready(Err(error)) = this.drain(cx) {
            this.closed = true;
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let switch = Handoff::Write.take();
        ready!(this.drain(cx))?;
        ready!(Pin::new(&mut this.io).poll_flush(cx))?;
        if switch {
            this.direct_tx.get_or_insert_default();
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.closed = true;
        ready!(this.drain(cx))?;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

impl<S: AsyncStream> AsyncStream for EncryptedStream<S> {
    fn peer_addr(&self) -> io::Result<Option<StreamAddr>> {
        self.io.peer_addr()
    }

    fn local_addr(&self) -> io::Result<Option<StreamAddr>> {
        self.io.local_addr()
    }

    fn tls_info(&self) -> Option<TlsInfo<'_>> {
        self.io.tls_info()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use xrustcore_transport::tls::direct;

    #[tokio::test]
    async fn vision_uses_the_next_go_ctr_bytes_for_fragmented_inner_headers() {
        let suite = CipherSuite::Aes256Gcm;
        let mut writer = records(Vec::new(), suite, Mode::Random);
        writer.write_all(b"protected").await.unwrap();
        std::future::poll_fn(|cx| direct::poll_flush(&mut writer, cx))
            .await
            .unwrap();
        let plain = [
            [23, 3, 3, 0, 30].as_slice(),
            &[41; 30],
            &[23, 3, 3, 0, 17],
            &[90; 17],
        ]
        .concat();
        for &byte in &plain {
            writer.write_u8(byte).await.unwrap();
        }
        let wire = writer.get_ref();
        let raw = &wire[wire.len() - plain.len()..];
        // Same lengths and cursor as headers #2/#3 in the Go vector below.
        assert_eq!(&raw[..5], &[0xd5, 0x70, 0x64, 0x66, 0x68]);
        assert_eq!(&raw[35..40], &[0xfb, 0x78, 0x31, 0xeb, 0xd6]);
        assert_eq!(&raw[5..35], &[41; 30]);
        let mut reader = records(wire.as_slice(), suite, Mode::Random);
        assert_eq!(reader.read_u8().await.unwrap(), b'p');
        let mut dst = [0; 9];
        let mut buf = ReadBuf::new(&mut dst);
        std::future::poll_fn(|cx| direct::poll_read(&mut reader, cx, &mut buf))
            .await
            .unwrap();
        assert_eq!(buf.filled(), b"rotected");
        for byte in plain {
            assert_eq!(reader.read_u8().await.unwrap(), byte);
        }
        assert_eq!(reader.read(&mut dst).await.unwrap(), 0);
    }

    fn records<S>(io: S, suite: CipherSuite, mode: Mode) -> EncryptedStream<S> {
        let key = Zeroizing::new(std::array::from_fn(|i| i as u8));
        let iv = [0xfc; 16];
        let direction = || Direction::new(Aead::new(suite, &iv, &*key), mode, &key, &iv);
        let traffic = Traffic {
            tx: direction(),
            rx: FirstRead::Records(direction()),
            key,
            resumed: false,
        };
        EncryptedStream::new(io, traffic, Vec::new())
    }

    #[tokio::test]
    async fn go_vectors_aead_and_continuous_header_mask() {
        // Go NewAEAD, EncodeHeader and NewCTR. The first 15 CTR bytes cover
        // three headers despite the intervening 24, 30 and 17 ciphertext bytes.
        for (suite, expected) in [
            (
                CipherSuite::Aes256Gcm,
                concat!(
                    "3c1912479151f24d434adc1d79af41427fc0ca9359dc1594c67415dc13",
                    "d570646668e042dffc4fb19aa08183249c00416110f6e0fda6e597f627c90c9eae54e8",
                    "fb7831ebd6e809893265d052f3a448a5524ff06d57a2"
                ),
            ),
            (
                CipherSuite::ChaCha20Poly1305,
                concat!(
                    "3c19124791ce1bf13564147359c044c4f251b2172dcfb32a06e881ec5d",
                    "d5706466685e047c067880749e154d9ccccde67fc4442393a9310c28e02f0968c87d6c",
                    "fb7831ebd666d765667ac9a3f26538a527f35daacabb"
                ),
            ),
        ] {
            let mut writer = records(Vec::new(), suite, Mode::Random);
            for chunk in [b"record-1".as_slice(), b"second message", b"\0"] {
                writer.write_all(chunk).await.unwrap();
            }
            let wire = writer.get_ref();
            let hex: String = wire.iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(hex, expected);
            let mut reader = records(wire.as_slice(), suite, Mode::Random);
            let mut plain = Vec::new();
            reader.read_to_end(&mut plain).await.unwrap();
            assert_eq!(plain, b"record-1second message\0");
        }
    }

    #[tokio::test]
    async fn split_writes_and_bounded_tls_lengths() {
        let mut writer = records(Vec::new(), CipherSuite::Aes256Gcm, Mode::XorPub);
        writer.write_all(&[1; 8193]).await.unwrap();
        let wire = writer.get_ref();
        assert_eq!(&wire[..5], &[23, 3, 3, 32, 16]);
        assert_eq!(&wire[8213..8218], &[23, 3, 3, 0, 17]);
        for len in [0u16, 16, 17, 16640, 16641, 65535] {
            let [a, b] = len.to_be_bytes();
            assert_eq!(
                header_len(&[23, 3, 3, a, b]).is_ok(),
                (17..=16640).contains(&len)
            );
        }
    }

    #[tokio::test]
    async fn every_record_prefix_and_mutation_fails_without_plaintext() {
        let suite = CipherSuite::ChaCha20Poly1305;
        let mut writer = records(Vec::new(), suite, Mode::Native);
        writer.write_all(b"authenticated only").await.unwrap();
        let wire = writer.get_ref();
        for i in 0..wire.len() {
            let mut changed = wire.clone();
            changed[i] ^= 0x80;
            for bytes in [&wire[..i], &changed] {
                let mut reader = records(bytes, suite, Mode::Native);
                let mut data = Vec::new();
                let result = reader.read_to_end(&mut data).await;
                assert!(data.is_empty());
                if bytes.is_empty() {
                    assert_eq!(result.unwrap(), 0);
                } else {
                    assert!(result.is_err());
                    assert!(reader.read_u8().await.is_err());
                }
            }
        }
    }

    #[tokio::test]
    async fn nonce_wrap_rekeys_on_ciphertext_before_masking() {
        let suite = CipherSuite::Aes256Gcm;
        let mut writer = records(Vec::new(), suite, Mode::Random);
        writer.tx.aead.nonce = MAX_NONCE;
        writer.write_all(b"last").await.unwrap();
        assert_eq!(writer.tx.aead.nonce, [0; 12]);
        writer.write_all(b"first").await.unwrap();
        let mut reader = records(writer.get_ref().as_slice(), suite, Mode::Random);
        reader.rx.as_mut().unwrap().aead.nonce = MAX_NONCE;
        let mut plain = Vec::new();
        reader.read_to_end(&mut plain).await.unwrap();
        assert_eq!(plain, b"lastfirst");
    }
}
